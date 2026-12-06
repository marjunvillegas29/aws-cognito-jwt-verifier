import { JwtVerificationError } from "./errors";

const REGION_RE = /^[a-z]{2}(-[a-z]+)+-\d+$/;
const USER_POOL_ID_RE = /^[a-z]{2}(-[a-z]+)+-\d+_[0-9A-Za-z]+$/;
const ISSUER_URL_RE = /^https:\/\/cognito-idp\.([a-z0-9-]+)\.amazonaws\.com\/([A-Za-z0-9_-]+)$/;

/**
 * Builds the issuer URL (`iss` claim) of a Cognito user pool.
 *
 * A user pool ID starts with its region (`ap-southeast-1_AbCdEfGhI`), so `region` is optional;
 * when given, it must match. Both are checked against strict patterns, so they can't point the
 * key download at another host.
 *
 * @throws JwtVerificationError with reason `InvalidConfiguration`.
 */
export function issuerFor(region: string | undefined, userPoolId: string): string {
  if (typeof userPoolId !== "string" || !USER_POOL_ID_RE.test(userPoolId)) {
    throw new JwtVerificationError("InvalidConfiguration", "Invalid user pool ID");
  }
  const poolRegion = userPoolId.slice(0, userPoolId.indexOf("_"));
  if (region !== undefined) {
    if (typeof region !== "string" || !REGION_RE.test(region)) {
      throw new JwtVerificationError("InvalidConfiguration", "Invalid region");
    }
    if (region !== poolRegion) {
      throw new JwtVerificationError("InvalidConfiguration", "region does not match the user pool ID");
    }
  }
  return `https://cognito-idp.${poolRegion}.amazonaws.com/${userPoolId}`;
}

export function parseIssuerUrl(url: unknown): string {
  const match = typeof url === "string" ? ISSUER_URL_RE.exec(url) : null;
  if (!match) {
    throw new JwtVerificationError("InvalidConfiguration", "Not a Cognito issuer URL");
  }
  const [, region = "", userPoolId = ""] = match;
  return issuerFor(region, userPoolId);
}

/** URL of the user pool's public keys. */
export function jwksUrl(issuer: string): string {
  return `${issuer}/.well-known/jwks.json`;
}
