export type JwtErrorReason =
  | "MalformedToken"
  | "UnsupportedAlgorithm"
  | "InvalidIssuer"
  | "InvalidKid"
  | "InvalidSignature"
  | "TokenExpired"
  | "TokenNotYetValid"
  | "InvalidTokenUse"
  | "InvalidClientId"
  | "InvalidScope"
  | "JwksFetchFailed"
  | "InvalidConfiguration";

/** Thrown by `CognitoJwtVerifier.verify()` when a token is rejected. */
export class JwtVerificationError extends Error {
  readonly reason: JwtErrorReason;

  constructor(reason: JwtErrorReason, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "JwtVerificationError";
    this.reason = reason;
  }

  /**
   * The HTTP status to answer with:
   * - `401` the token is missing, invalid, expired or not meant for this app: the client should sign in again
   * - `403` the token is valid but lacks a required scope: the user isn't allowed to do this
   * - `500` the verifier is misconfigured (`InvalidConfiguration`): a bug in the server's setup
   * - `503` the user pool's keys couldn't be downloaded (`JwksFetchFailed`): temporary, retry later
   */
  get status(): 401 | 403 | 500 | 503 {
    switch (this.reason) {
      case "InvalidScope":
        return 403;
      case "InvalidConfiguration":
        return 500;
      case "JwksFetchFailed":
        return 503;
      default:
        return 401;
    }
  }

  /** Error name as reported by v1.x (jsonwebtoken naming), used by `checkJwt()`. */
  get legacyName(): string {
    switch (this.reason) {
      case "TokenExpired":
        return "TokenExpiredError";
      case "TokenNotYetValid":
        return "NotBeforeError";
      default:
        return "JsonWebTokenError";
    }
  }
}
