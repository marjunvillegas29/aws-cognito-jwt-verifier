# Changelog

## Unreleased

### Added

- **Set options once:** the constructor takes the `verify()` options (`userPoolId`, `region`, `tokenUse`, `clientId`, `requiredScopes`) as defaults, so `verify(token)` needs no options. Options passed to `verify()` override them, and invalid defaults throw in the constructor. The legacy `checkJwt()` ignores these defaults.
- **`preload()`** downloads the user pools' public keys at startup, so the first request doesn't wait and setup mistakes show up immediately.
- **`JwtVerificationError.status`:** the HTTP status to answer with (`401`, `403`, `500` or `503`).
- **Several user pools:** `userPoolId` accepts an array. A token from any listed pool is accepted, and the token's `iss` claim picks the pool.
- **`region` is now optional,** because it's part of the user pool ID. If given, it must match the pool ID's region; a mismatch, which could never verify a token before, now rejects with `InvalidConfiguration`.
- **Scope checks:** the `requiredScopes` option requires the token to have every listed scope (new reason `InvalidScope`).
- Runs in browsers and on edge runtimes (Cloudflare Workers, Vercel and Next.js Edge, Deno, Bun) as well as Node.js. The library now uses only web standards (Web Crypto, `fetch`, `atob`/`btoa`, `TextEncoder`/`TextDecoder`) instead of Node.js's `crypto` module and `Buffer`. The API is unchanged.

### Changed

- In TypeScript, all `verify()` options are now optional, because they can come from the constructor. A missing `userPoolId`, `tokenUse` or `clientId` is still rejected, with `InvalidConfiguration`, but when the code runs rather than at compile time.
- `verify()` now validates its `tokenUse` and `clientId` options. A missing or invalid value, such as `tokenUse: undefined`, `tokenUse: "Access"` or `clientId: []`, rejects with reason `InvalidConfiguration`. Before, every token was rejected with a misleading reason such as `InvalidTokenUse` or `InvalidClientId`.
- Tokens must have the `token_use` (`"access"` or `"id"`), `sub` and `iat` claims; otherwise they are rejected as `MalformedToken`. Every Cognito token has them, so this only makes the returned `CognitoJwtPayload` type accurate.

### Security

- Tokens with a `crit` header are rejected, as RFC 7515 requires for unsupported extensions. Cognito never sets this header.
- Keys in the user pool's key set marked for another purpose (`use` other than `sig`) or another algorithm (`alg` other than `RS256`) are ignored.

## 2.0.0

A rewrite of the library with no runtime dependencies. Code written for 1.x keeps working: `checkJwt()` and `getPublicKey()` keep their signatures, and `checkJwt()` keeps its JSON string result.

### Breaking changes

- Requires Node.js 20 or later.
- Constructor options are now validated. Invalid values, such as a string or `NaN` for `clockToleranceSec`, throw a `JwtVerificationError` with reason `InvalidConfiguration`.
- `checkJwt()` messages changed in a few cases:
  - An unknown key ID returns `"Invalid kid"`, without the key ID.
  - A malformed token returns `"Not a valid JWT Token"`, without the token.
- `getPublicKey()` only accepts Cognito issuer URLs (`https://cognito-idp.<region>.amazonaws.com/<userPoolId>`).
- Errors are no longer written to `console.log`.

### Added

- `verify(token, options)`: resolves with the token's payload, or throws a `JwtVerificationError` with a `reason`. It can also check `token_use` and the app client ID (`client_id` for access tokens, `aud` for ID tokens).
- TypeScript types: `CognitoJwtPayload`, `VerifyOptions`, `CognitoJwtVerifierOptions`, `CheckJwtResult`, `JwtErrorReason`, `Jwk`, `FetchLike`.
- Constructor options: `jwksCacheTtlMs`, `fetchTimeoutMs`, `clockToleranceSec`, `maxTokenLength` and `fetch`.
- The user pool's public keys are cached for 1 hour and downloaded again when Cognito rotates them.
- Works with ES modules (`import`) as well as CommonJS (`require`).

### Fixed

- Tokens signed with the first key of the user pool's key set were always rejected.
- An unknown key ID caused an internal error instead of a clear "Invalid kid" result.
- The public keys were downloaded on every call.

### Security

- Removed `axios@0.19`, `jsonwebtoken@8` and `jwk-to-pem`, which had known vulnerabilities. The library now uses only Node.js built-ins.
- Only RS256 tokens are accepted. Tokens using `none`, `HS256` or other algorithms are rejected.
- Each token has exactly one valid spelling: token parts must be strict base64url.
- Tokens longer than `maxTokenLength` (16384 characters by default) are rejected before they're decoded.
- Error messages never include values taken from the token.
- The region and user pool ID are checked against a strict pattern before they're used in a URL.
- Failed key downloads wait 5 seconds before retrying.
- While a refresh fails, the existing keys stay in use for up to 24 hours.
- Redirects are not followed.

## 1.3.7 and earlier

Original releases (2020–2022).
