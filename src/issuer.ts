import { JwtVerificationError } from "./errors";

const REGION_RE = /^[a-z]{2}(-[a-z]+)+-\d+$/;
const USER_POOL_ID_RE = /^[a-z]{2}(-[a-z]+)+-\d+_[0-9A-Za-z]+$/;
const ISSUER_URL_RE = /^https:\/\/cognito-idp\.([a-z0-9-]+)\.amazonaws\.com\/([A-Za-z0-9_-]+)$/;

export function issuerFor(region: string, userPoolId: string): string {
  if (typeof region !== "string" || !REGION_RE.test(region)) {
    throw new JwtVerificationError("InvalidConfiguration", "Invalid region");
  }
  if (typeof userPoolId !== "string" || !USER_POOL_ID_RE.test(userPoolId)) {
    throw new JwtVerificationError("InvalidConfiguration", "Invalid user pool ID");
  }
  return `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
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
