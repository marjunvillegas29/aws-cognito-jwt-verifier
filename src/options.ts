import { JwtVerificationError } from "./errors";
import type { CognitoJwtVerifierOptions, FetchLike } from "./types";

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
