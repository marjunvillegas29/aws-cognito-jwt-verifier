import { JwtVerificationError } from "./errors";
import { issuerFor } from "./issuer";
import type { CognitoJwtVerifierOptions, FetchLike, VerifyOptions } from "./types";

/** Largest delay Node timers accept; bigger values would fire immediately. */
const MAX_TIMER_MS = 2_147_483_647;

export const DEFAULT_OPTIONS = {
  jwksCacheTtlMs: 60 * 60 * 1000,
  fetchTimeoutMs: 5000,
  clockToleranceSec: 0,
  maxTokenLength: 16384,
} as const;

/** Constructor options with defaults applied and every value validated. */
export interface ResolvedOptions {
  jwksCacheTtlMs: number;
  fetchTimeoutMs: number;
  clockToleranceSec: number;
  maxTokenLength: number;
  fetch: FetchLike;
}

export function resolveOptions(options: CognitoJwtVerifierOptions): ResolvedOptions {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new JwtVerificationError("InvalidConfiguration", "fetch must be a function");
  }
  return {
    jwksCacheTtlMs: numberOption("jwksCacheTtlMs", options.jwksCacheTtlMs, DEFAULT_OPTIONS.jwksCacheTtlMs, 0),
    fetchTimeoutMs: numberOption(
      "fetchTimeoutMs",
      options.fetchTimeoutMs,
      DEFAULT_OPTIONS.fetchTimeoutMs,
      1,
      MAX_TIMER_MS,
    ),
    clockToleranceSec: numberOption(
      "clockToleranceSec",
      options.clockToleranceSec,
      DEFAULT_OPTIONS.clockToleranceSec,
      0,
    ),
    maxTokenLength: numberOption("maxTokenLength", options.maxTokenLength, DEFAULT_OPTIONS.maxTokenLength, 1),
    fetch: fetchImpl,
  };
}

function numberOption(
  name: string,
  value: unknown,
  fallback: number,
  min: number,
  max: number = Number.MAX_SAFE_INTEGER,
): number {
  if (value === undefined) return fallback;
  if (typeof value === "number" && Number.isFinite(value) && value >= min && value <= max) {
    return value;
  }
  const range =
    max === Number.MAX_SAFE_INTEGER
      ? `${name} must be a finite number of at least ${min}`
      : `${name} must be a number from ${min} to ${max}`;
  const hint = typeof value === "string" ? " (got a string: convert it with Number())" : "";
  throw new JwtVerificationError("InvalidConfiguration", range + hint);
}

/** The `verify()` options, validated. */
export interface VerifyRules {
  /** Issuer URL of every accepted user pool. */
  issuers: readonly string[];
  tokenUse: VerifyOptions["tokenUse"];
  clientId: readonly string[] | null;
  requiredScopes: readonly string[];
}

/** The `verify()` options that can also be set once, as defaults, in the constructor. */
export const VERIFY_OPTION_NAMES = ["userPoolId", "region", "tokenUse", "clientId", "requiredScopes"] as const;

/** Picks the `verify()` options out of the constructor options, leaving out unset ones. */
export function pickVerifyDefaults(options: Partial<VerifyOptions>): Partial<VerifyOptions> {
  return mergeVerifyOptions({}, options);
}

/** Per-call options override the defaults; an option set to `undefined` doesn't erase a default. */
export function mergeVerifyOptions(
  defaults: Partial<VerifyOptions>,
  // unknown: JavaScript callers can pass anything (e.g. null), whatever the TypeScript types say.
  overrides: unknown,
): Partial<VerifyOptions> {
  const merged: Record<string, unknown> = { ...defaults };
  if (overrides !== undefined && (typeof overrides !== "object" || overrides === null)) {
    throw new JwtVerificationError("InvalidConfiguration", "verify() options must be an object");
  }
  for (const name of VERIFY_OPTION_NAMES) {
    const value = (overrides as Record<string, unknown> | undefined)?.[name];
    if (value !== undefined) merged[name] = value;
  }
  return merged;
}

/**
 * Checks the defaults given to the constructor, so mistakes show up when the app starts.
 * Each default is checked on its own; required ones may still be given per call instead.
 *
 * @throws JwtVerificationError with reason `InvalidConfiguration`.
 */
export function validateVerifyDefaults(defaults: Partial<VerifyOptions>): void {
  const { region, userPoolId, tokenUse, clientId, requiredScopes } = defaults as Record<keyof VerifyOptions, unknown>;
  if (userPoolId !== undefined) resolveIssuers(region, userPoolId);
  else if (region !== undefined) resolveRegion(region);
  if (tokenUse !== undefined) resolveTokenUse(tokenUse);
  if (clientId !== undefined) resolveClientId(clientId);
  resolveScopes(requiredScopes);
}

/**
 * Validates the options of `verify()` (defaults already merged in).
 *
 * A missing or misspelled value would otherwise reject every token with a confusing reason
 * (e.g. "Expected an undefined token"), so it is reported as a configuration error instead.
 *
 * @throws JwtVerificationError with reason `InvalidConfiguration`.
 */
export function resolveVerifyRules(options: Partial<VerifyOptions>): VerifyRules {
  // Read as unknown: JavaScript callers can pass anything, whatever the TypeScript types say.
  const { region, userPoolId, tokenUse, clientId, requiredScopes } = options as Record<keyof VerifyOptions, unknown>;
  return {
    issuers: resolveIssuers(region, userPoolId),
    tokenUse: resolveTokenUse(tokenUse),
    clientId: resolveClientId(clientId),
    requiredScopes: resolveScopes(requiredScopes),
  };
}

/** Issuer URLs of the given user pool(s). */
export function resolveIssuers(region: unknown, userPoolId: unknown): string[] {
  const pools = stringList(userPoolId);
  if (!pools) {
    throw new JwtVerificationError(
      "InvalidConfiguration",
      "userPoolId must be a user pool ID or a non-empty array of user pool IDs (in verify() or the constructor)",
    );
  }
  return [...new Set(pools.map((pool) => issuerFor(resolveRegion(region), pool)))];
}

function resolveRegion(region: unknown): string | undefined {
  if (region !== undefined && typeof region !== "string") {
    throw new JwtVerificationError("InvalidConfiguration", "Invalid region");
  }
  return region;
}

function resolveTokenUse(tokenUse: unknown): VerifyOptions["tokenUse"] {
  if (tokenUse !== "access" && tokenUse !== "id" && tokenUse !== null) {
    throw new JwtVerificationError(
      "InvalidConfiguration",
      'tokenUse must be "access", "id" or null (in verify() or the constructor)',
    );
  }
  return tokenUse;
}

function resolveClientId(clientId: unknown): string[] | null {
  const clients = clientId === null ? null : stringList(clientId);
  if (clients === undefined) {
    throw new JwtVerificationError(
      "InvalidConfiguration",
      "clientId must be a non-empty string, a non-empty array of non-empty strings, or null (in verify() or the constructor)",
    );
  }
  return clients;
}

function resolveScopes(requiredScopes: unknown): string[] {
  const scopes = requiredScopes === undefined ? [] : stringList(requiredScopes);
  if (!scopes || scopes.some((scope) => /\s/.test(scope))) {
    throw new JwtVerificationError(
      "InvalidConfiguration",
      "requiredScopes must be a scope or a non-empty array of scopes, without spaces",
    );
  }
  return scopes;
}

/** A non-empty string, or a non-empty array of non-empty strings, as a list; otherwise undefined. */
function stringList(value: unknown): string[] | undefined {
  const list: unknown[] = Array.isArray(value) ? value : [value];
  if (list.length === 0 || !list.every((item) => typeof item === "string" && item.length > 0)) {
    return undefined;
  }
  return list as string[];
}
