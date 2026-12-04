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
