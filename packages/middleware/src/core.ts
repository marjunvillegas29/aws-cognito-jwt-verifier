// Framework-free logic: read the Bearer token, verify it, check groups.
import type { CognitoJwtPayload } from "aws-cognito-jwt-verifier";
import type { AuthErrorStatus, AuthResult, CognitoAuthOptions } from "./types";

const ERRORS: Record<AuthErrorStatus, string> = {
  401: "Unauthorized",
  403: "Forbidden",
  500: "Internal Server Error",
  503: "Service Unavailable",
};

/**
 * Checks an `Authorization` header value. Never throws for a bad token: it returns the error
 * response to send instead. Use it to support a framework that has no adapter here.
 */
export async function authenticate(authorization: unknown, options: CognitoAuthOptions): Promise<AuthResult> {
  const token = readBearerToken(authorization);
  if (token === null) return failure(401, "Bearer");

  let user: CognitoJwtPayload;
  try {
    user = await options.verifier.verify(token, { requiredScopes: options.requiredScopes });
  } catch (err) {
    if (!isVerificationError(err)) throw err;
    return failure(err.status);
  }

  if (options.groups && !inAnyGroup(user, options.groups)) return failure(403);
  return { ok: true, user };
}

/** Throws a TypeError for wrong settings, so mistakes show up when the app starts. */
export function checkOptions(options: CognitoAuthOptions): void {
  const o = options as Partial<Record<keyof CognitoAuthOptions, unknown>> | undefined;
  const verifier = o?.verifier as { verify?: unknown } | undefined;
  if (typeof verifier?.verify !== "function") {
    throw new TypeError("cognitoAuth: `verifier` must be a CognitoJwtVerifier");
  }
  const groups = o?.groups;
  if (
    groups !== undefined &&
    !(Array.isArray(groups) && groups.length > 0 && groups.every((g) => typeof g === "string" && g !== ""))
  ) {
    throw new TypeError("cognitoAuth: `groups` must be a non-empty array of group names");
  }
}

/** The token from `Authorization: Bearer <token>`, or null. */
function readBearerToken(authorization: unknown): string | null {
  if (typeof authorization !== "string") return null;
  const match = /^Bearer +(\S+)$/i.exec(authorization);
  return match?.[1] ?? null;
}

function inAnyGroup(user: CognitoJwtPayload, groups: string[]): boolean {
  const userGroups = user["cognito:groups"];
  return Array.isArray(userGroups) && groups.some((g) => userGroups.includes(g));
}

// Checked by shape, not instanceof, so it works even if the app has its own copy of the verifier.
function isVerificationError(err: unknown): err is Error & { status: AuthErrorStatus } {
  return err instanceof Error && err.name === "JwtVerificationError" && "status" in err;
}

function failure(status: AuthErrorStatus, wwwAuthenticate?: string): AuthResult {
  // RFC 6750: tell the client why a Bearer token was refused.
  const challenge =
    wwwAuthenticate ??
    (status === 401
      ? 'Bearer error="invalid_token"'
      : status === 403
        ? 'Bearer error="insufficient_scope"'
        : undefined);
  return {
    ok: false,
    status,
    error: ERRORS[status],
    headers: challenge ? { "WWW-Authenticate": challenge } : {},
  };
}
