/** Claims of a Cognito access or ID token, as returned by `verify()`. */
export interface CognitoJwtPayload {
  sub: string;
  iss: string;
  exp: number;
  iat: number;
  token_use: "access" | "id";
  auth_time?: number;
  client_id?: string;
  aud?: string;
  username?: string;
  scope?: string;
  "cognito:groups"?: string[];
  [claim: string]: unknown;
}

/** A JSON Web Key as published in the user pool's `/.well-known/jwks.json`. */
export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  [param: string]: unknown;
}

/** Minimal fetch signature the verifier needs; the global `fetch` satisfies it. */
export type FetchLike = (
  url: string,
  // `any` so the declarations need neither @types/node nor the DOM lib for AbortSignal.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  init: { signal: any; redirect: "error" },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

/** Options for `CognitoJwtVerifier.verify()`. */
export interface VerifyOptions {
  /**
   * Cognito user pool ID, e.g. `ap-southeast-1_AbCdEfGhI`, or several: a token from any of them
   * is accepted (its `iss` claim picks the pool).
   */
  userPoolId: string | string[];
  /**
   * AWS region of the user pool, e.g. `ap-southeast-1`. Optional: the pool ID already contains it.
   * When given, it must match the region in every pool ID.
   */
  region?: string;
  /** Required `token_use` claim. Pass `null` to accept both access and ID tokens. */
  tokenUse: "access" | "id" | null;
  /** Allowed app client ID(s), checked against `client_id` (access) or `aud` (ID). `null` skips the check. */
  clientId: string | string[] | null;
  /**
   * OAuth scopes the token must have, e.g. `"orders/read"` or `["orders/read", "orders/write"]`.
   * The token's `scope` claim must contain **all** of them. Only access tokens have scopes.
   */
  requiredScopes?: string | string[];
}

/**
 * Options for the `CognitoJwtVerifier` constructor.
 *
 * Besides the settings below, it takes any `verify()` option (`userPoolId`, `region`, `tokenUse`,
 * `clientId`, `requiredScopes`) as a default for every `verify()` call. Options passed to
 * `verify()` override these defaults.
 */
export interface CognitoJwtVerifierOptions extends Partial<VerifyOptions> {
  /** How long a downloaded JWKS is reused, in ms. A number of 0 or more. Default: 1 hour. */
  jwksCacheTtlMs?: number;
  /** Timeout for the JWKS request, in ms. A number above 0. Default: 5 seconds. */
  fetchTimeoutMs?: number;
  /** Allowed clock skew for `exp` / `nbf`, in seconds. A number of 0 or more. Default: 0. */
  clockToleranceSec?: number;
  /** Custom fetch implementation (proxies, tests). Default: global `fetch`. */
  fetch?: FetchLike;
  /** Longest token accepted, in characters; longer tokens are rejected before decoding. A number above 0. Default: 16384. */
  maxTokenLength?: number;
}

/** Shape of the JSON string returned by the legacy `checkJwt()` method. */
export type CheckJwtResult =
  { status: true; code: 200; message: string; data: CognitoJwtPayload } | { status: false; code: 401; message: string };
