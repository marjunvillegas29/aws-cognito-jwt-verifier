import { JwtVerificationError } from "./errors";
import { jwksUrl } from "./issuer";
import type { FetchLike, Jwk } from "./types";

/** Don't download the keys again for an unknown kid more often than this. */
const MIN_REFETCH_INTERVAL_MS = 60_000;
/** After a failed download, wait this long before trying again. */
const RETRY_AFTER_FAILURE_MS = 5_000;
/** While refreshes keep failing, keep using expired keys for at most this long past their TTL. */
const MAX_STALE_MS = 24 * 60 * 60 * 1000;

export interface PublicKey {
  jwk: Jwk;
  key: CryptoKey;
}

interface KeySet {
  keys: ReadonlyMap<string, PublicKey>;
  fetchedAt: number;
}

interface FetchFailure {
  at: number;
  error: JwtVerificationError;
}

export interface JwksCacheOptions {
  ttlMs: number;
  fetchTimeoutMs: number;
  fetch: FetchLike;
}

export class JwksCache {
  readonly #options: JwksCacheOptions;
  readonly #sets = new Map<string, KeySet>();
  readonly #inflight = new Map<string, Promise<KeySet>>();
  readonly #failures = new Map<string, FetchFailure>();

  constructor(options: JwksCacheOptions) {
    this.#options = options;
  }

  /** @throws JwtVerificationError with reason `InvalidKid` or `JwksFetchFailed`. */
  async getKey(issuer: string, kid: string): Promise<CryptoKey> {
    let set = await this.#load(issuer, false);
    let entry = set.keys.get(kid);
    // Unknown kid: Cognito may have rotated its keys, so refresh (rate-limited).
    if (!entry && Date.now() - set.fetchedAt >= MIN_REFETCH_INTERVAL_MS) {
      set = await this.#load(issuer, true);
      entry = set.keys.get(kid);
    }
    if (!entry) {
      throw new JwtVerificationError("InvalidKid", "Invalid kid");
    }
    return entry.key;
  }

  /** @throws JwtVerificationError with reason `JwksFetchFailed`. */
  async getKeys(issuer: string): Promise<ReadonlyMap<string, PublicKey>> {
    return (await this.#load(issuer, false)).keys;
  }

  async #load(issuer: string, forceRefresh: boolean): Promise<KeySet> {
    const cached = this.#sets.get(issuer);
    if (!forceRefresh && cached && Date.now() - cached.fetchedAt < this.#options.ttlMs) {
      return cached;
    }

    // A download failed recently: don't hit the endpoint again yet (stops request floods
    // during an outage). Use the expired keys meanwhile if we still may.
    const failure = this.#failures.get(issuer);
    if (failure && Date.now() - failure.at < RETRY_AFTER_FAILURE_MS) {
      const stale = this.#usableStale(cached);
      if (stale) return stale;
      throw new JwtVerificationError("JwksFetchFailed", failure.error.message, { cause: failure.error });
    }

    const pending = this.#inflight.get(issuer);
    if (pending) return pending;

    const download = this.#download(issuer)
      .then(
        (set) => {
          this.#sets.set(issuer, set);
          this.#failures.delete(issuer);
          return set;
        },
        (cause: unknown) => {
          const error =
            cause instanceof JwtVerificationError
              ? cause
              : new JwtVerificationError("JwksFetchFailed", `Could not fetch JWKS for ${issuer}`, { cause });
          this.#failures.set(issuer, { at: Date.now(), error });
          // Refresh failed: keep the keys we already have rather than rejecting every token.
          const stale = this.#usableStale(cached);
          if (stale) return stale;
          throw error;
        },
      )
      .finally(() => this.#inflight.delete(issuer));
    this.#inflight.set(issuer, download);
    return download;
  }

  /** Expired cached keys, if they are not too old to keep trusting while refreshes fail. */
  #usableStale(cached: KeySet | undefined): KeySet | undefined {
    if (cached && Date.now() - cached.fetchedAt < this.#options.ttlMs + MAX_STALE_MS) {
      return cached;
    }
    return undefined;
  }

  async #download(issuer: string): Promise<KeySet> {
    const url = jwksUrl(issuer);
    let body: unknown;
    try {
      const res = await this.#options.fetch(url, {
        signal: AbortSignal.timeout(this.#options.fetchTimeoutMs),
        redirect: "error", // the real Cognito endpoint never redirects
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      body = await res.json();
    } catch (cause) {
      throw new JwtVerificationError("JwksFetchFailed", `Could not fetch JWKS from ${url}`, { cause });
    }
    return { keys: await parseKeys(body, url), fetchedAt: Date.now() };
  }
}

/** Turns a JWKS document into usable RSA public keys, skipping any key that isn't one. */
async function parseKeys(body: unknown, url: string): Promise<Map<string, PublicKey>> {
  const list = (body as { keys?: unknown } | null)?.keys;
  if (!Array.isArray(list)) {
    throw new JwtVerificationError("JwksFetchFailed", `JWKS from ${url} has no keys`);
  }
  const keys = new Map<string, PublicKey>();
  for (const jwk of list as (Jwk | null)[]) {
    if (jwk?.kty !== "RSA" || typeof jwk.kid !== "string") continue;
    // Only keys meant for RS256 signatures (a key without `use` or `alg` is accepted, as the spec allows).
    if ((jwk.use !== undefined && jwk.use !== "sig") || (jwk.alg !== undefined && jwk.alg !== "RS256")) continue;
    try {
      keys.set(jwk.kid, { jwk, key: await importRs256Key(jwk) });
    } catch {
      // Not a valid RSA public key: skip it rather than failing the whole set.
    }
  }
  return keys;
}

function importRs256Key(jwk: Jwk): Promise<CryptoKey> {
  const { kty, n, e } = jwk;
  return crypto.subtle.importKey(
    "jwk",
    { kty, n, e, alg: "RS256", ext: true } as JsonWebKey,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    true,
    ["verify"],
  );
}
