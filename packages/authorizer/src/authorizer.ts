// API Gateway Lambda authorizer for Cognito tokens.
import type { CognitoJwtPayload } from "aws-cognito-jwt-verifier";
import type {
  AuthorizerContext,
  AuthorizerEvent,
  AuthorizerResponse,
  CognitoAuthorizerOptions,
  PolicyResponse,
} from "./types";

/**
 * Creates the authorizer handler. Works with REST APIs (TOKEN and REQUEST), HTTP APIs (payload 2.0,
 * simple responses) and WebSocket APIs.
 *
 * - no token, or an invalid / expired one: 401
 * - valid token, but not in `groups` or missing a scope: 403
 */
export function cognitoAuthorizer(
  options: CognitoAuthorizerOptions,
): (event: AuthorizerEvent) => Promise<AuthorizerResponse> {
  checkOptions(options);

  return async (event) => {
    const token = readToken(event);
    // API Gateway answers 401 when the authorizer fails with exactly "Unauthorized".
    if (token === null) throw new Error("Unauthorized");

    let user: CognitoJwtPayload;
    try {
      user = await options.verifier.verify(token, { requiredScopes: options.requiredScopes });
    } catch (err) {
      const status = (err as { status?: unknown }).status;
      if (status === 401) throw new Error("Unauthorized");
      if (status !== 403) throw err; // 500 / 503: a setup or network problem, let it show in the logs
      return deny(event);
    }

    if (options.groups && !inAnyGroup(user, options.groups)) return deny(event);
    return allow(event, user);
  };
}

function readToken(event: AuthorizerEvent): string | null {
  if (event.type === "TOKEN") return stripBearer(event.authorizationToken);

  const header = findHeader(event.headers, "authorization");
  if (header !== undefined) return stripBearer(header);

  // Browsers can't set headers on a WebSocket, so allow `?token=` on connect only.
  if ("requestContext" in event && event.requestContext?.eventType === "CONNECT") {
    const query = event.queryStringParameters?.token;
    if (query) return query;
  }
  return null;
}

/** Accepts "Bearer <token>" or the bare token. */
function stripBearer(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const token = value.replace(/^Bearer +/i, "");
  return /^\S+$/.test(token) ? token : null;
}

function findHeader(headers: Record<string, string | undefined> | null | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name) return value;
  }
  return undefined;
}

function allow(event: AuthorizerEvent, user: CognitoJwtPayload): AuthorizerResponse {
  const context = toContext(user);
  if ("version" in event) return { isAuthorized: true, context };
  return { ...policy("Allow", event.methodArn, user.sub), context };
}

function deny(event: AuthorizerEvent): AuthorizerResponse {
  if ("version" in event) return { isAuthorized: false };
  return policy("Deny", event.methodArn, "unauthorized");
}

function policy(effect: "Allow" | "Deny", methodArn: string, principalId: string): PolicyResponse {
  return {
    principalId,
    policyDocument: {
      Version: "2012-10-17",
      Statement: [{ Action: "execute-api:Invoke", Effect: effect, Resource: wholeStage(methodArn) }],
    },
  };
}

/**
 * arn:aws:execute-api:region:account:apiId/stage/GET/orders -> arn:aws:execute-api:region:account:apiId/stage/*
 *
 * API Gateway caches the policy per token. A policy for only this route would wrongly deny the
 * same user on other routes while cached, so it covers the whole stage.
 */
function wholeStage(methodArn: string): string {
  const [api, stage] = methodArn.split("/");
  return stage ? `${api ?? ""}/${stage}/*` : methodArn;
}

/** Claims as flat values: arrays become comma-separated, objects become JSON. */
function toContext(user: CognitoJwtPayload): AuthorizerContext {
  const context: AuthorizerContext = {};
  for (const [key, value] of Object.entries(user)) {
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") context[key] = value;
    else if (Array.isArray(value)) context[key] = value.join(",");
    else if (value !== null && value !== undefined) context[key] = JSON.stringify(value);
  }
  return context;
}

function inAnyGroup(user: CognitoJwtPayload, groups: string[]): boolean {
  const userGroups = user["cognito:groups"];
  return Array.isArray(userGroups) && groups.some((g) => userGroups.includes(g));
}

function checkOptions(options: CognitoAuthorizerOptions): void {
  const o = options as Partial<Record<keyof CognitoAuthorizerOptions, unknown>> | undefined;
  const verifier = o?.verifier as { verify?: unknown } | undefined;
  if (typeof verifier?.verify !== "function") {
    throw new TypeError("cognitoAuthorizer: `verifier` must be a CognitoJwtVerifier");
  }
  const groups = o?.groups;
  if (
    groups !== undefined &&
    !(Array.isArray(groups) && groups.length > 0 && groups.every((g) => typeof g === "string" && g !== ""))
  ) {
    throw new TypeError("cognitoAuthorizer: `groups` must be a non-empty array of group names");
  }
}
