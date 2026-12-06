import { JwtVerificationError } from "./errors";
import type { JsonObject } from "./token";
import type { CognitoJwtPayload, VerifyOptions } from "./types";

/**
 * Returns the token's issuer if it is one of the accepted user pools.
 *
 * @throws JwtVerificationError with reason `InvalidIssuer`.
 */
export function matchIssuer(payload: JsonObject, issuers: readonly string[]): string {
  const issuer = issuers.find((accepted) => accepted === payload.iss);
  if (issuer === undefined) {
    throw new JwtVerificationError("InvalidIssuer", "Invalid issuer");
  }
  return issuer;
}

export interface ClaimRules {
  clockToleranceSec: number;
  tokenUse: VerifyOptions["tokenUse"];
  /** Allowed app client IDs, already validated; `null` skips the check. */
  clientId: readonly string[] | null;
  /** Scopes the token must all have; empty skips the check. */
  requiredScopes: readonly string[];
}

export function assertClaims(
  payload: JsonObject,
  rules: ClaimRules,
  nowSec: number = Math.floor(Date.now() / 1000),
): CognitoJwtPayload {
  const { clockToleranceSec, tokenUse, clientId, requiredScopes } = rules;

  if (typeof payload.exp !== "number") {
    throw new JwtVerificationError("MalformedToken", "Token has no exp claim");
  }
  if (nowSec >= payload.exp + clockToleranceSec) {
    throw new JwtVerificationError("TokenExpired", "Token expired");
  }
  if (typeof payload.nbf === "number" && nowSec + clockToleranceSec < payload.nbf) {
    throw new JwtVerificationError("TokenNotYetValid", "Token not active yet");
  }

  // Every Cognito token has these; checking them makes the returned CognitoJwtPayload type true.
  if (payload.token_use !== "access" && payload.token_use !== "id") {
    throw new JwtVerificationError("MalformedToken", "Token has no valid token_use claim");
  }
  if (typeof payload.sub !== "string" || typeof payload.iat !== "number") {
    throw new JwtVerificationError("MalformedToken", "Token is missing the sub or iat claim");
  }

  if (tokenUse !== null && payload.token_use !== tokenUse) {
    throw new JwtVerificationError("InvalidTokenUse", `Expected an ${tokenUse} token`);
  }

  if (clientId !== null) {
    // Cognito puts the app client in `client_id` for access tokens and in `aud` for ID tokens.
    const actual = payload.token_use === "id" ? payload.aud : payload.client_id;
    if (typeof actual !== "string" || !clientId.includes(actual)) {
      throw new JwtVerificationError("InvalidClientId", "Client ID not allowed");
    }
  }

  if (requiredScopes.length > 0) {
    // The `scope` claim is a space-separated list; only access tokens have it.
    const granted = typeof payload.scope === "string" ? payload.scope.split(" ") : [];
    if (!requiredScopes.every((scope) => granted.includes(scope))) {
      throw new JwtVerificationError("InvalidScope", "Missing required scope");
    }
  }

  return payload as CognitoJwtPayload;
}
