import { assertClaims, matchIssuer } from "./claims";
import { parseIssuerUrl } from "./issuer";
import { bytesToBase64 } from "./encoding";
import { JwksCache } from "./jwks";
import { legacyFailure, legacySuccess } from "./legacy";
import {
  mergeVerifyOptions,
  pickVerifyDefaults,
  resolveIssuers,
  resolveOptions,
  resolveVerifyRules,
  validateVerifyDefaults,
} from "./options";
import type { ResolvedOptions, VerifyRules } from "./options";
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
  /** `verify()` options given to the constructor. */
  readonly #defaults: Partial<VerifyOptions>;
  /** The defaults, validated once, when they are complete on their own. */
  readonly #defaultRules: VerifyRules | undefined;

  /**
   * @param options Settings, plus optional defaults for every `verify()` call (`userPoolId`,
   *   `region`, `tokenUse`, `clientId`, `requiredScopes`).
   * @throws JwtVerificationError (reason `InvalidConfiguration`) if an option is not a valid value.
   */
  constructor(options: CognitoJwtVerifierOptions = {}) {
    this.#options = resolveOptions(options);
    this.#defaults = pickVerifyDefaults(options);
    validateVerifyDefaults(this.#defaults);
    this.#defaultRules = tryResolve(this.#defaults);
    this.#jwks = new JwksCache({
      ttlMs: this.#options.jwksCacheTtlMs,
      fetchTimeoutMs: this.#options.fetchTimeoutMs,
      fetch: this.#options.fetch,
    });
  }

  /**
   * Verifies a Cognito JWT. Resolves with the token payload, or rejects with a
   * `JwtVerificationError` describing why the token is not valid.
   *
   * @param options Override the defaults given to the constructor for this call. `userPoolId`,
   *   `tokenUse` and `clientId` must be set here or in the constructor.
   */
  async verify(token: string, options?: Partial<VerifyOptions>): Promise<CognitoJwtPayload> {
    const rules =
      options === undefined && this.#defaultRules
        ? this.#defaultRules
        : resolveVerifyRules(mergeVerifyOptions(this.#defaults, options));
    return this.#verify(token, rules);
  }

  /**
   * Downloads the public keys of the user pool(s) now, so the first `verify()` call doesn't wait
   * for them, and a wrong pool ID or network problem shows up at startup.
   *
   * @param userPoolId The pool(s) to load. Default: the `userPoolId` given to the constructor.
   * @throws JwtVerificationError with reason `InvalidConfiguration` or `JwksFetchFailed`.
   */
  async preload(userPoolId?: string | string[]): Promise<void> {
    const issuers =
      userPoolId === undefined
        ? resolveIssuers(this.#defaults.region, this.#defaults.userPoolId)
        : resolveIssuers(undefined, userPoolId);
    await Promise.all(issuers.map((issuer) => this.#jwks.getKeys(issuer)));
  }

  async #verify(token: string, rules: VerifyRules): Promise<CognitoJwtPayload> {
    const decoded = decodeToken(token, this.#options.maxTokenLength);
    const kid = readKeyId(decoded.header);
    // Picks the user pool from the token's `iss`, before downloading keys, so tokens from other
    // issuers cost no network request. Nothing in the token is trusted until the signature is checked.
    const issuer = matchIssuer(decoded.payload, rules.issuers);

    const key = await this.#jwks.getKey(issuer, kid);
    await assertValidSignature(decoded, key);

    return assertClaims(decoded.payload, {
      clockToleranceSec: this.#options.clockToleranceSec,
      tokenUse: rules.tokenUse,
      clientId: rules.clientId,
      requiredScopes: rules.requiredScopes,
    });
  }

  async checkJwt(tokenData: string, region: string, userPoolId: string): Promise<string> {
    try {
      // v1.x behavior: ignores the constructor's verify() defaults.
      const rules = resolveVerifyRules({ region, userPoolId, tokenUse: null, clientId: null });
      return legacySuccess(await this.#verify(tokenData, rules));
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

/** Validated rules for the given options, or undefined if they are incomplete. */
function tryResolve(options: Partial<VerifyOptions>): VerifyRules | undefined {
  try {
    return resolveVerifyRules(options);
  } catch {
    return undefined;
  }
}
