import { assertClaims, assertIssuer } from "./claims";
import { issuerFor, parseIssuerUrl } from "./issuer";
import { bytesToBase64 } from "./encoding";
import { JwksCache } from "./jwks";
import { legacyFailure, legacySuccess } from "./legacy";
import { resolveOptions, resolveTokenRules } from "./options";
import type { ResolvedOptions } from "./options";
import { assertValidSignature, decodeToken, readKeyId } from "./token";
import type { CognitoJwtPayload, CognitoJwtVerifierOptions, Jwk, VerifyOptions } from "./types";

/**
 * Verifies JWTs issued by AWS Cognito user pools.
 *
 * Create one instance and reuse it: it caches each user pool's public keys.
 */
export class CognitoJwtVerifier {
  readonly #options: ResolvedOptions;
  readonly #jwks: JwksCache;

  constructor(options: CognitoJwtVerifierOptions = {}) {
    this.#options = resolveOptions(options);
    this.#jwks = new JwksCache({
      ttlMs: this.#options.jwksCacheTtlMs,
      fetchTimeoutMs: this.#options.fetchTimeoutMs,
      fetch: this.#options.fetch,
    });
  }

  async verify(token: string, options: VerifyOptions): Promise<CognitoJwtPayload> {
    const issuer = issuerFor(options.region, options.userPoolId);
    const rules = resolveTokenRules(options);
    const decoded = decodeToken(token, this.#options.maxTokenLength);
    const kid = readKeyId(decoded.header);
    // Checked before downloading keys, so tokens from other issuers cost no network request.
    assertIssuer(decoded.payload, issuer);

    const key = await this.#jwks.getKey(issuer, kid);
    await assertValidSignature(decoded, key);

    return assertClaims(decoded.payload, {
      clockToleranceSec: this.#options.clockToleranceSec,
      tokenUse: rules.tokenUse,
      clientId: rules.clientId,
    });
  }

  async checkJwt(tokenData: string, region: string, userPoolId: string): Promise<string> {
    try {
      return legacySuccess(await this.verify(tokenData, { region, userPoolId, tokenUse: null, clientId: null }));
    } catch (error) {
      return legacyFailure(error);
    }
  }

  async getPublicKey(cognitoIssuer: string): Promise<Record<string, { instance: Jwk; pem: string }>> {
    const keys = await this.#jwks.getKeys(parseIssuerUrl(cognitoIssuer));
    // Object.fromEntries defines own properties, so a kid like "__proto__" can't replace the prototype.
    const entries = await Promise.all(
      [...keys].map(async ([kid, { jwk, key }]) => [kid, { instance: jwk, pem: await toPem(key) }] as const),
    );
    return Object.fromEntries(entries);
  }
}

async function toPem(key: CryptoKey): Promise<string> {
  const der = new Uint8Array(await crypto.subtle.exportKey("spki", key));
  const lines = bytesToBase64(der).match(/.{1,64}/g) ?? [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----\n`;
}
