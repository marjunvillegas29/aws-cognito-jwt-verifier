import { JwtVerificationError } from "./errors";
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

/** The token rules from `verify()` options, validated. */
export interface TokenRules {
  tokenUse: VerifyOptions["tokenUse"];
  clientId: readonly string[] | null;
}

/**
 * Validates the `tokenUse` and `clientId` options of `verify()`.
 *
 * A missing or misspelled value would otherwise reject every token with a confusing reason
 * (e.g. "Expected an undefined token"), so it is reported as a configuration error instead.
 *
 * @throws JwtVerificationError with reason `InvalidConfiguration`.
 */
export function resolveTokenRules(options: VerifyOptions): TokenRules {
  // Read as unknown: JavaScript callers can pass anything, whatever the TypeScript types say.
  const { tokenUse, clientId } = options as { tokenUse: unknown; clientId: unknown };
  if (tokenUse !== "access" && tokenUse !== "id" && tokenUse !== null) {
    throw new JwtVerificationError("InvalidConfiguration", 'tokenUse must be "access", "id" or null');
  }
  if (clientId === null) return { tokenUse, clientId: null };
  const list: unknown[] = Array.isArray(clientId) ? clientId : [clientId];
  if (list.length === 0 || !list.every((id) => typeof id === "string" && id.length > 0)) {
    throw new JwtVerificationError(
      "InvalidConfiguration",
      "clientId must be a non-empty string, a non-empty array of non-empty strings, or null",
    );
  }
  return { tokenUse, clientId: list as string[] };
}
