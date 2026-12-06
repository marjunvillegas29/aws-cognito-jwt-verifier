// Types for the API Gateway Lambda authorizer.
import type { CognitoJwtVerifier } from "aws-cognito-jwt-verifier";

/** Settings for cognitoAuthorizer(). */
export interface CognitoAuthorizerOptions {
  /** The verifier to use. Give it `userPoolId`, `tokenUse` and `clientId` when you create it. */
  verifier: CognitoJwtVerifier;
  /** The user must be in at least one of these Cognito groups. */
  groups?: string[];
  /** Scopes the token must have (all of them). */
  requiredScopes?: string | string[];
}

/** REST API authorizer of type TOKEN. */
export interface TokenAuthorizerEvent {
  type: "TOKEN";
  authorizationToken: string;
  methodArn: string;
}

/** REST API or WebSocket API authorizer of type REQUEST. */
export interface RequestAuthorizerEvent {
  type: "REQUEST";
  methodArn: string;
  headers?: Record<string, string | undefined> | null;
  queryStringParameters?: Record<string, string | undefined> | null;
  requestContext?: { eventType?: string };
}

/** HTTP API authorizer, payload format 2.0. */
export interface HttpApiAuthorizerEvent {
  version: "2.0";
  type: "REQUEST";
  routeArn: string;
  headers?: Record<string, string | undefined>;
}

export type AuthorizerEvent = TokenAuthorizerEvent | RequestAuthorizerEvent | HttpApiAuthorizerEvent;

/** Values passed to your Lambda in `requestContext.authorizer`. API Gateway only allows flat values. */
export type AuthorizerContext = Record<string, string | number | boolean>;

/** IAM policy response, for REST and WebSocket APIs. */
export interface PolicyResponse {
  principalId: string;
  policyDocument: {
    Version: "2012-10-17";
    Statement: { Action: "execute-api:Invoke"; Effect: "Allow" | "Deny"; Resource: string }[];
  };
  context?: AuthorizerContext;
}

/** Simple response, for HTTP APIs with "simple responses" turned on. */
export interface SimpleResponse {
  isAuthorized: boolean;
  context?: AuthorizerContext;
}

export type AuthorizerResponse = PolicyResponse | SimpleResponse;
