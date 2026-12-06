# AWS Cognito JWT Verifier

Verify JSON Web Tokens issued by an AWS Cognito user pool, with no runtime dependencies.

> **Runs on servers, in browsers and on edge runtimes.** It uses only web standards (Web Crypto, `fetch`), so the same package works in Node.js, React/Vue/Angular apps, Cloudflare Workers and more.

It checks that a token:

- is a well-formed JWT signed with RS256
- has a valid signature, using the user pool's public keys (JWKS), which are downloaded once and cached
- was issued by your user pool (`iss`)
- has not expired (`exp`) and is already active (`nbf`)
- is the expected kind of token (`token_use`: `access` or `id`)
- was issued to one of your app clients (`client_id` for access tokens, `aud` for ID tokens)

Works in TypeScript and JavaScript, with CommonJS and ES modules.

## Where it runs

| Environment | Supported |
|---|---|
| Node.js 20 or later: Express, Fastify, Koa, NestJS, Hapi | ✅ |
| AWS Lambda (Node.js 20 or later), including API Gateway Lambda authorizers | ✅ |
| Next.js and Nuxt, on both the Node.js and Edge runtimes | ✅ |
| Browser apps: React, Vue, Angular, Svelte (modern browsers) | ✅ |
| Edge runtimes: Cloudflare Workers, Vercel Edge, Deno, Bun | ✅ |
| React Native | ⚠️ Only with a Web Crypto polyfill (React Native has no `crypto.subtle`) |

The library needs these standard globals: `crypto.subtle`, `fetch`, `AbortSignal.timeout`, `atob`/`btoa` and `TextEncoder`/`TextDecoder`. Cognito's key endpoint allows requests from any website (CORS), so browsers can download the keys directly. The test suite runs it in Node.js and in a sandbox that has only these browser globals.

### In the browser: for convenience, not security

Verifying a token in the browser is useful for the user experience, for example to notice an expired session and sign the user in again before calling your API. It **can't protect your data**: users control their browser and can skip or change any check. Your API must still verify every token on the server:

1. The front end signs in with Cognito (for example with Amplify or the Cognito hosted UI) and gets the tokens.
2. The front end sends the access token to your API in the `Authorization: Bearer <token>` header.
3. Your API verifies the token with this library before handling the request.

Example in a React or Vue app:

```typescript
import { CognitoJwtVerifier } from "aws-cognito-jwt-verifier";

const verifier = new CognitoJwtVerifier();

export async function isSessionValid(accessToken: string): Promise<boolean> {
  try {
    await verifier.verify(accessToken, {
      region: "ap-southeast-1",
      userPoolId: "ap-southeast-1_AbCdEfGhI",
      tokenUse: "access",
      clientId: "your-app-client-id",
    });
    return true;
  } catch {
    return false; // expired or invalid: send the user to sign in again
  }
}
```

### Example: Express middleware

```typescript
import express from "express";
import { CognitoJwtVerifier, JwtVerificationError } from "aws-cognito-jwt-verifier";

const verifier = new CognitoJwtVerifier({
  userPoolId: "ap-southeast-1_AbCdEfGhI",
  tokenUse: "access",
  clientId: "your-app-client-id",
});
await verifier.preload(); // download the keys at startup; fails fast on a wrong pool ID

const app = express();

app.use(async (req, res, next) => {
  const token = req.headers.authorization?.replace(/^Bearer /, "");
  if (!token) return res.status(401).json({ message: "Missing token" });
  try {
    res.locals.user = await verifier.verify(token);
    next();
  } catch (err) {
    const status = err instanceof JwtVerificationError ? err.status : 500;
    res.status(status).json({ message: status === 403 ? "Forbidden" : "Unauthorized" });
  }
});
```

## Installation

```bash
npm install aws-cognito-jwt-verifier
```

## Usage

The package works in both TypeScript and plain JavaScript. It ships compiled JavaScript with type definitions included, so you don't need to install any `@types` package.

In every example, create **one** verifier and reuse it, so the user pool's public keys stay cached between requests.

### Set options once

Give the `verify()` options to the constructor, and every `verify()` call uses them:

```typescript
const verifier = new CognitoJwtVerifier({
  userPoolId: "ap-southeast-1_AbCdEfGhI",
  tokenUse: "access",
  clientId: "your-app-client-id",
});

const payload = await verifier.verify(token);
```

Options passed to `verify()` override these defaults for that call only, for example `verifier.verify(idToken, { tokenUse: "id" })`. Invalid defaults throw right away in the constructor, so a typo shows up when your app starts, not on the first request. You can also pass every option to `verify()` instead, as in the examples below.

`userPoolId`, `tokenUse` and `clientId` must be set, either in the constructor or in `verify()`. TypeScript can't tell which one you used, so a missing value is reported when the code runs, as `InvalidConfiguration`.

### Preload the keys at startup

```typescript
await verifier.preload();                       // the constructor's userPoolId(s)
await verifier.preload("us-east-1_JkLmNoPqR");  // or specific pools
```

`preload()` downloads the user pools' public keys right away, so the first `verify()` call doesn't wait for them; this helps with AWS Lambda cold starts. It also makes a wrong pool ID (`InvalidConfiguration`) or a network problem (`JwksFetchFailed`) show up at startup. It's optional: without it, keys are downloaded on the first `verify()` call.

`verify()` takes these options:

| Option | Description |
|---|---|
| `userPoolId` | Cognito user pool ID, e.g. `ap-southeast-1_AbCdEfGhI`, or an array of them ([several user pools](#several-user-pools)) |
| `region` | Optional. AWS region of the user pool, e.g. `ap-southeast-1`. The user pool ID already contains it; if you pass it, it must match |
| `tokenUse` | `"access"`, `"id"`, or `null` to accept both |
| `clientId` | Your app client ID: a string, an array of strings, or `null` to skip the check |
| `requiredScopes` | Optional. Scopes the token must **all** have, e.g. `"orders/read"` or `["orders/read", "orders/write"]` ([scope checks](#scope-checks)) |

`tokenUse` and `clientId` are required. A missing or invalid value, such as `tokenUse: "Access"` or `clientId: []`, makes `verify()` reject with reason `InvalidConfiguration` instead of rejecting every token with a misleading reason.

### TypeScript

```typescript
import {
  CognitoJwtVerifier,
  JwtVerificationError,
  type CognitoJwtPayload,
} from "aws-cognito-jwt-verifier";

const verifier = new CognitoJwtVerifier();

export async function getUser(token: string): Promise<CognitoJwtPayload | null> {
  try {
    const payload = await verifier.verify(token, {
      region: "ap-southeast-1",
      userPoolId: "ap-southeast-1_AbCdEfGhI",
      tokenUse: "access",
      clientId: "your-app-client-id",
    });
    console.log(payload.sub, payload["cognito:groups"]);
    return payload;
  } catch (err) {
    if (err instanceof JwtVerificationError) {
      console.log(err.reason); // e.g. "TokenExpired", "InvalidSignature"
    }
    return null;
  }
}
```

### JavaScript (CommonJS, `require`)

```javascript
const { CognitoJwtVerifier, JwtVerificationError } = require("aws-cognito-jwt-verifier");

const verifier = new CognitoJwtVerifier();

async function getUser(token) {
  try {
    const payload = await verifier.verify(token, {
      region: "ap-southeast-1",
      userPoolId: "ap-southeast-1_AbCdEfGhI",
      tokenUse: "access",
      clientId: "your-app-client-id",
    });
    console.log(payload.sub, payload["cognito:groups"]);
    return payload;
  } catch (err) {
    if (err instanceof JwtVerificationError) {
      console.log(err.reason); // e.g. "TokenExpired", "InvalidSignature"
    }
    return null;
  }
}

module.exports = { getUser };
```

With promises instead of `async`/`await`:

```javascript
verifier
  .verify(token, {
    region: "ap-southeast-1",
    userPoolId: "ap-southeast-1_AbCdEfGhI",
    tokenUse: "access",
    clientId: "your-app-client-id",
  })
  .then((payload) => console.log(payload.sub))
  .catch((err) => console.log(err.reason));
```

### JavaScript (ES modules, `import`)

Use this in `.mjs` files, or when your `package.json` has `"type": "module"`.

```javascript
import { CognitoJwtVerifier, JwtVerificationError } from "aws-cognito-jwt-verifier";

const verifier = new CognitoJwtVerifier();

export async function getUser(token) {
  try {
    return await verifier.verify(token, {
      region: "ap-southeast-1",
      userPoolId: "ap-southeast-1_AbCdEfGhI",
      tokenUse: "access",
      clientId: "your-app-client-id",
    });
  } catch (err) {
    if (err instanceof JwtVerificationError) {
      console.log(err.reason);
    }
    return null;
  }
}
```

In plain JavaScript, editors such as VS Code still read the bundled type definitions, so you get autocomplete for the options and for `err.reason`.

### Error reasons

`JwtVerificationError.reason` is one of:

`MalformedToken`, `UnsupportedAlgorithm`, `InvalidIssuer`, `InvalidKid`, `InvalidSignature`, `TokenExpired`, `TokenNotYetValid`, `InvalidTokenUse`, `InvalidClientId`, `InvalidScope`, `JwksFetchFailed`, `InvalidConfiguration`.

`JwtVerificationError.status` gives the HTTP status to answer with:

| `status` | Reasons | Meaning |
|---|---|---|
| `401` | every token problem: malformed, wrong signature, expired, wrong issuer, token type or app client | Not signed in, or the session expired: the client should sign in again |
| `403` | `InvalidScope` | The token is valid, but doesn't allow this action |
| `500` | `InvalidConfiguration` | The verifier is set up wrongly: a bug on the server |
| `503` | `JwksFetchFailed` | Cognito's keys couldn't be downloaded: temporary, try again later |

### Several user pools

Pass an array of user pool IDs to accept tokens from any of them. The token's `iss` claim picks the pool, so no extra network requests are made, and each pool's keys are cached separately. The pools can be in different regions.

```typescript
const payload = await verifier.verify(token, {
  userPoolId: ["ap-southeast-1_AbCdEfGhI", "us-east-1_JkLmNoPqR"],
  tokenUse: "access",
  clientId: ["web-app-client-id", "mobile-app-client-id"],
});
console.log(payload.iss); // tells you which pool issued the token
```

`clientId` applies to all the listed pools. App client IDs are unique across user pools, so list every app client you accept.

### Scope checks

Access tokens carry OAuth scopes in their `scope` claim, for example custom scopes from a resource server such as `orders/read`. With `requiredScopes`, the token must have **every** listed scope, otherwise `verify()` rejects with reason `InvalidScope`:

```typescript
await verifier.verify(token, {
  userPoolId: "ap-southeast-1_AbCdEfGhI",
  tokenUse: "access",
  clientId: "your-app-client-id",
  requiredScopes: ["orders/read", "orders/write"],
});
```

Scopes are compared exactly: `orders` doesn't match `orders/read`. ID tokens have no scopes, so use `requiredScopes` with access tokens.

### Options

```typescript
new CognitoJwtVerifier({
  jwksCacheTtlMs: 3600000,  // how long to reuse downloaded keys (default 1 hour)
  fetchTimeoutMs: 5000,     // timeout for downloading keys (default 5 seconds)
  clockToleranceSec: 0,     // allowed clock skew for exp/nbf (default 0)
  fetch: customFetch,       // optional fetch implementation, e.g. for a proxy
  maxTokenLength: 16384,    // longer tokens are rejected before decoding (default 16384)
});
```

Numbers must be real numbers. The constructor throws a `JwtVerificationError` with reason `InvalidConfiguration` for anything else: strings, `NaN`, `Infinity`, negative values, or `0` where it isn't allowed. A setting that can't be read would otherwise switch a check off quietly; for example, a `NaN` clock tolerance would let expired tokens through. Convert environment variables first:

```javascript
new CognitoJwtVerifier({ clockToleranceSec: Number(process.env.JWT_CLOCK_TOLERANCE ?? 0) });
```

How the public keys are downloaded:

- If a token uses a key ID the verifier hasn't seen, which happens after Cognito rotates its keys, it downloads the keys again, at most once a minute.
- If a download fails, it waits 5 seconds before trying again, so an outage doesn't send a download request for every incoming token.
- If refreshing expired keys fails, it keeps using the keys it already has for up to 24 hours, so a short Cognito outage doesn't reject every token.
- Redirects are not followed.

## Legacy API (v1)

> **Warning:** `checkJwt()` is kept only so 1.x code keeps working. Use `verify()` in new code. `checkJwt()` is less safe in two ways:
>
> - It accepts **any** token from the user pool: ID tokens where you expect access tokens, and tokens issued to **any** app client in the pool.
> - It always returns a string, even when the token is invalid, and a non-empty string is always truthy. Code like `if (await verifier.checkJwt(...))` lets **every** token through. Always `JSON.parse()` the result and check `status === true`.

`checkJwt()` still works the way it did in 1.x. It resolves, and never rejects, with a **JSON string**:

TypeScript:

```typescript
import { CognitoJwtVerifier, type CheckJwtResult } from "aws-cognito-jwt-verifier";

const verifier = new CognitoJwtVerifier();
const result: CheckJwtResult = JSON.parse(
  await verifier.checkJwt(token, "ap-southeast-1", "ap-southeast-1_AbCdEfGhI"),
);
// { status: true, code: 200, message: "Congrats! Your token is valid", data: { ...payload } }
// { status: false, code: 401, message: "TokenExpiredError" }
```

JavaScript:

```javascript
const { CognitoJwtVerifier } = require("aws-cognito-jwt-verifier");

const verifier = new CognitoJwtVerifier();
verifier.checkJwt(token, "ap-southeast-1", "ap-southeast-1_AbCdEfGhI").then((res) => {
  const result = JSON.parse(res);
  console.log(result.status, result.message);
});
```

## Upgrading from 1.x

The full list of changes is in [CHANGELOG.md](CHANGELOG.md).

- Requires Node.js 20 or later. `axios`, `jsonwebtoken` and `jwk-to-pem` are no longer needed.
- Fixes a bug where tokens signed with the first key in the user pool's JWKS were always rejected.
- An unknown `kid` now returns `"Invalid kid"` instead of failing with an internal error.
- Error messages no longer include values taken from the token (such as `kid`, `iss` or `alg`), so they are safe to log.
- Tokens must be strict base64url, so each token has exactly one valid spelling. Tokens longer than `maxTokenLength` (16384 characters by default) are rejected.
- `getPublicKey()` only accepts Cognito issuer URLs (`https://cognito-idp.<region>.amazonaws.com/<userPoolId>`).
- Constructor options are validated. Invalid values, such as a string or `NaN` for `clockToleranceSec`, now throw instead of being used.
- Error messages no longer contain the token, and errors are no longer written to `console.log`.
- `checkJwt()` and `getPublicKey()` keep their signatures. `getPublicKey()` now returns every key.
- `checkJwt()` returns error messages in the 1.x format, such as `TokenExpiredError` and `JsonWebTokenError`. A malformed token now gives `"Not a valid JWT Token"`, without the token itself.

## Security notes

- **Hard-code the region and user pool ID, or read them from your own configuration.** Never take them from the request or from the token itself. Anyone can create their own Cognito user pool, so an app that verifies against whichever pool a token names would accept an attacker's tokens.
- **Always set `tokenUse` and `clientId`.** Passing `null` accepts ID tokens where you expect access tokens, and tokens issued to any app client in the pool.
- **Revoked tokens stay valid until they expire.** Verification happens locally, without calling AWS, so a token that was revoked (for example with Cognito's `RevokeToken` or global sign-out) still passes until its `exp` time. Keep token lifetimes short. If you need instant revocation, also keep a blocklist of the `jti` or `origin_jti` claim.
- **Only show `err.reason` or a generic message to users.** Error messages never include values from the token, but they're meant for your logs, not for end users.

To report a security problem, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Development

```bash
npm install
npm test         # build with tsc, then run the tests with node --test
npm run check    # typecheck + lint + format check + tests (also runs before npm publish)
npm run format   # format the code with Prettier
```

Project layout:

```text
src/
  index.ts      public exports (the only entry point)
  verifier.ts   CognitoJwtVerifier: verify(), plus the legacy checkJwt() and getPublicKey()
  token.ts      splitting and decoding a JWT, algorithm and signature checks
  encoding.ts   base64url and UTF-8 helpers using only web standards
  claims.ts     issuer, expiry, token_use and client ID checks
  jwks.ts       downloading and caching the user pool's public keys
  issuer.ts     building and validating Cognito issuer URLs
  options.ts    constructor option defaults and validation
  legacy.ts     the v1.x checkJwt() result format
  errors.ts     JwtVerificationError and its reasons
  types.ts      public TypeScript types
test/           tests run against the built dist/, the way users load the package
scripts/        check-real-token.js, for testing against a real user pool
```

To check the build against real tokens from your own user pool (tokens are read from environment variables and never printed):

```bash
COGNITO_REGION=ap-southeast-1 COGNITO_USER_POOL_ID=ap-southeast-1_AbCdEfGhI \
COGNITO_CLIENT_ID=your-app-client-id ACCESS_TOKEN=eyJ... ID_TOKEN=eyJ... \
npm run check:real-token
```

### Releasing

Releases are published to npm by GitHub Actions ([release.yml](.github/workflows/release.yml)) when a version tag is pushed. 

1. Commit your changes and add an entry to [CHANGELOG.md](CHANGELOG.md).
2. Bump the version. This updates `package.json`, commits, and creates the `vX.Y.Z` tag:
   ```bash
   npm version patch   # bug fixes          2.0.0 -> 2.0.1
   npm version minor   # new features        2.0.0 -> 2.1.0
   npm version major   # breaking changes    2.0.0 -> 3.0.0
   ```
3. Push the commit and the tag:
   ```bash
   git push --follow-tags
   ```

The workflow runs every check on Node 20, 22 and 24, makes sure the tag matches `package.json`, and publishes. Prereleases such as `2.1.0-beta.0` (made with `npm version prerelease --preid=beta`) are published under the `beta` dist-tag, so `npm install aws-cognito-jwt-verifier` keeps installing the latest stable version.

## License

[MIT](LICENSE)
