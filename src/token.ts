import { verify as cryptoVerify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { JwtVerificationError } from "./errors";

/** Characters allowed in one JWT segment (unpadded base64url). */
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export type JsonObject = Record<string, unknown>;

/** A JWT split into its parts. Nothing in it is trusted until the signature is verified. */
export interface DecodedToken {
  header: JsonObject;
  payload: JsonObject;
  /** `<header>.<payload>` exactly as in the token: the bytes the signature covers. */
  signingInput: string;
  signature: Buffer;
}

export function decodeToken(token: unknown, maxLength: number): DecodedToken {
  if (typeof token !== "string") {
    throw new JwtVerificationError("MalformedToken", "Not a valid JWT");
  }
  if (token.length > maxLength) {
    throw new JwtVerificationError("MalformedToken", "Token too large");
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts.every(isCanonicalBase64Url)) {
    throw new JwtVerificationError("MalformedToken", "Not a valid JWT");
  }
  const [h = "", p = "", s = ""] = parts;
  try {
    const header: unknown = JSON.parse(Buffer.from(h, "base64url").toString("utf8"));
    const payload: unknown = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
    if (!isJsonObject(header) || !isJsonObject(payload)) throw new Error("not a JSON object");
    return { header, payload, signingInput: `${h}.${p}`, signature: Buffer.from(s, "base64url") };
  } catch (cause) {
    throw new JwtVerificationError("MalformedToken", "Not a valid JWT", { cause });
  }
}

export function readKeyId(header: JsonObject): string {
  if (header.alg !== "RS256") {
    throw new JwtVerificationError("UnsupportedAlgorithm", "Unsupported algorithm");
  }
  // RFC 7515: a `crit` header lists extensions the receiver must understand. We support none,
  // and Cognito never sets it, so any token carrying it is rejected.
  if (header.crit !== undefined) {
    throw new JwtVerificationError("MalformedToken", "Unsupported crit header");
  }
  if (typeof header.kid !== "string") {
    throw new JwtVerificationError("InvalidKid", "Token header has no kid");
  }
  return header.kid;
}

/** @throws JwtVerificationError with reason `InvalidSignature`. */
export function assertValidSignature(token: DecodedToken, key: KeyObject): void {
  if (!cryptoVerify("RSA-SHA256", Buffer.from(token.signingInput), key, token.signature)) {
    throw new JwtVerificationError("InvalidSignature", "Invalid signature");
  }
}

/** Strict base64url that re-encodes to exactly the same text (no padding, no spare bits set). */
function isCanonicalBase64Url(part: string): boolean {
  return BASE64URL_RE.test(part) && Buffer.from(part, "base64url").toString("base64url") === part;
}

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
