import { base64UrlToBytes, bytesToBase64Url, utf8Decode, utf8Encode } from "./encoding";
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
  signature: Uint8Array<ArrayBuffer>;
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
    const header: unknown = JSON.parse(utf8Decode(base64UrlToBytes(h)));
    const payload: unknown = JSON.parse(utf8Decode(base64UrlToBytes(p)));
    if (!isJsonObject(header) || !isJsonObject(payload)) throw new Error("not a JSON object");
    return { header, payload, signingInput: `${h}.${p}`, signature: base64UrlToBytes(s) };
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
export async function assertValidSignature(token: DecodedToken, key: CryptoKey): Promise<void> {
  // Web Crypto (browsers, Node.js 20+, edge runtimes). The key was imported for RS256 only.
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, token.signature, utf8Encode(token.signingInput));
  if (!valid) {
    throw new JwtVerificationError("InvalidSignature", "Invalid signature");
  }
}

/** Strict base64url that re-encodes to exactly the same text (no padding, no spare bits set). */
function isCanonicalBase64Url(part: string): boolean {
  // A length of 4n+1 can't be valid base64 (it would hold 6 bits of a byte).
  if (!BASE64URL_RE.test(part) || part.length % 4 === 1) return false;
  try {
    return bytesToBase64Url(base64UrlToBytes(part)) === part;
  } catch {
    return false;
  }
}

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
