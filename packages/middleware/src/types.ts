// Types shared by every framework adapter.
import type { CognitoJwtPayload, CognitoJwtVerifier } from "aws-cognito-jwt-verifier";

/** Settings for the middleware. */
export interface CognitoAuthOptions {
  /** The verifier to use. Give it `userPoolId`, `tokenUse` and `clientId` when you create it. */
  verifier: CognitoJwtVerifier;
  /** Scopes the token must have (all of them). Answers 403 when one is missing. */
  requiredScopes?: string | string[];
  /** The user must be in at least one of these Cognito groups. Answers 403 otherwise. */
  groups?: string[];
}

/** The HTTP statuses the middleware answers with. */
export type AuthErrorStatus = 401 | 403 | 500 | 503;

/** Result of authenticate(): the verified user, or the error response to send. */
export type AuthResult =
  | { ok: true; user: CognitoJwtPayload }
  | { ok: false; status: AuthErrorStatus; error: string; headers: Record<string, string> };
