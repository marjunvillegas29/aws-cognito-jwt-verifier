/**
 * Support for the v1.x `checkJwt()` result format. Kept only for backward compatibility.
 */
import { JwtVerificationError } from "./errors";
import type { CheckJwtResult, CognitoJwtPayload } from "./types";

export function legacySuccess(data: CognitoJwtPayload): string {
  const result: CheckJwtResult = { status: true, code: 200, message: "Congrats! Your token is valid", data };
  return JSON.stringify(result);
}

export function legacyFailure(error: unknown): string {
  const result: CheckJwtResult = { status: false, code: 401, message: legacyMessage(error) };
  return JSON.stringify(result);
}

/** The error message v1.x would have returned (jsonwebtoken naming where it applies). */
function legacyMessage(error: unknown): string {
  if (!(error instanceof JwtVerificationError)) {
    return error instanceof Error ? error.message : String(error);
  }
  switch (error.reason) {
    case "MalformedToken":
      return "Not a valid JWT Token";
    case "InvalidKid":
    case "InvalidConfiguration":
    case "JwksFetchFailed":
      return error.message;
    default:
      return error.legacyName;
  }
}
