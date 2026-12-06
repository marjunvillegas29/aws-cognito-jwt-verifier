// Types for the fake user pool.

/** Settings for createTestUserPool(). */
export interface TestUserPoolOptions {
  /** Default: "us-east-1_TestPool1". */
  userPoolId?: string;
  /** Default: "test-client-id". */
  clientId?: string;
}

/** Settings for accessToken() and idToken(). */
export interface TestTokenOptions {
  /** Default: a random UUID. */
  sub?: string;
  /** Default: "test-user". */
  username?: string;
  /** Put into `cognito:groups`. */
  groups?: string[];
  /** Access token only. Default: "aws.cognito.signin.user.admin". */
  scope?: string;
  /** ID token only. */
  email?: string;
  /** Seconds until the token expires. Use a negative number for an expired token. Default: 3600. */
  expiresIn?: number;
  /** Extra claims; they override the ones above. */
  claims?: Record<string, unknown>;
}

/** A fetch that only answers the pool's JWKS URL. */
export type TestFetch = (url: string) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export interface TestUserPool {
  userPoolId: string;
  region: string;
  issuer: string;
  clientId: string;
  /** The public keys, as served at `${issuer}/.well-known/jwks.json`. */
  jwks: { keys: Record<string, unknown>[] };
  /** Pass this as the verifier's `fetch` option. */
  fetch: TestFetch;
  /** `userPoolId`, `clientId` and `fetch`, ready for `new CognitoJwtVerifier(...)`. */
  verifierOptions: { userPoolId: string; clientId: string; fetch: TestFetch };
  /** A signed access token. */
  accessToken(options?: TestTokenOptions): Promise<string>;
  /** A signed ID token. */
  idToken(options?: TestTokenOptions): Promise<string>;
  /** Signs any payload as-is, for odd cases. */
  sign(payload: Record<string, unknown>, header?: Record<string, unknown>): Promise<string>;
}
