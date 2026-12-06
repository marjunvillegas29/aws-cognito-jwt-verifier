# AWS Cognito JWT

Verify AWS Cognito tokens anywhere: Node.js, browsers, edge runtimes and AWS Lambda. Zero dependencies, TypeScript types
included.

| Package | What it does | |
|---|---|---|
| [aws-cognito-jwt-verifier](packages/verifier#readme) | Verifies Cognito access and ID tokens. The core of everything below | [![npm](https://img.shields.io/npm/v/aws-cognito-jwt-verifier)](https://www.npmjs.com/package/aws-cognito-jwt-verifier) |
| [aws-cognito-jwt-middleman](packages/middleware#readme) | Protect API routes in one line: Express, NestJS, Fastify, Hono, Next.js and more | [![npm](https://img.shields.io/npm/v/aws-cognito-jwt-middleman)](https://www.npmjs.com/package/aws-cognito-jwt-middleman) |
| [aws-cognito-jwt-lambda-authorizer](packages/authorizer#readme) | API Gateway Lambda authorizer for REST, HTTP and WebSocket APIs | [![npm](https://img.shields.io/npm/v/aws-cognito-jwt-lambda-authorizer)](https://www.npmjs.com/package/aws-cognito-jwt-lambda-authorizer) |
| [aws-cognito-jwt-tester](packages/testing#readme) | A fake user pool for tests: signed tokens, no AWS needed | [![npm](https://img.shields.io/npm/v/aws-cognito-jwt-tester)](https://www.npmjs.com/package/aws-cognito-jwt-tester) |

## Quick start

```sh
npm install aws-cognito-jwt-verifier
```

```js
const { CognitoJwtVerifier } = require("aws-cognito-jwt-verifier");

const verifier = new CognitoJwtVerifier({
  userPoolId: "ap-southeast-1_AbCdEfGhI",
  tokenUse: "access",
  clientId: "your-app-client-id",
});

const payload = await verifier.verify(token); // throws if the token isn't valid
```

See the [verifier's README](packages/verifier#readme) for all options.

## Development

Requires Node.js 20 or later (`.nvmrc` has the version CI uses).

```sh
npm install      # installs every package and links them together
npm test         # builds and tests every package
npm run check    # typecheck + lint + format check + tests, the same as CI
npm run format   # format the code with Prettier
```

Work on one package with `-w`:

```sh
npm test -w aws-cognito-jwt-middleman
```

Layout:

```text
packages/
  verifier/     aws-cognito-jwt-verifier            the core; the others build on it
  testing/      aws-cognito-jwt-tester
  middleware/   aws-cognito-jwt-middleman
  authorizer/   aws-cognito-jwt-lambda-authorizer
tsconfig.base.json   TypeScript settings shared by every package
eslint.config.mjs    lint rules for every package
```

The packages are npm workspaces: inside this repo, `require("aws-cognito-jwt-verifier")` loads `packages/verifier`, so
every package is always tested against the current verifier code. Tests run against each package's built `dist/`, the
way users load it.

To check the verifier against real tokens from your own user pool (tokens are read from environment variables and never
printed):

```sh
COGNITO_REGION=ap-southeast-1 COGNITO_USER_POOL_ID=ap-southeast-1_AbCdEfGhI \
COGNITO_CLIENT_ID=your-app-client-id ACCESS_TOKEN=eyJ... ID_TOKEN=eyJ... \
npm run check:real-token -w aws-cognito-jwt-verifier
```

## Releasing

GitHub Actions ([release.yml](.github/workflows/release.yml)) publishes a package to npm when its tag is pushed. It runs
every check on Node 20, 22 and 24, makes sure the tag matches the package's version, and publishes with npm trusted
publishing (no token needed).

| Package | Folder | Tag |
|---|---|---|
| aws-cognito-jwt-verifier | `packages/verifier` | `v2.3.1` |
| aws-cognito-jwt-tester | `packages/testing` | `testing-v0.1.3` |
| aws-cognito-jwt-middleman | `packages/middleware` | `middleware-v0.1.1` |
| aws-cognito-jwt-lambda-authorizer | `packages/authorizer` | `authorizer-v0.1.5` |

```sh
npm version patch -w packages/verifier   # patch: fixes, minor: features, major: breaking changes
git commit -am "verifier 2.3.1"
git tag v2.3.1                           # npm version doesn't create tags inside workspaces
git push && git push origin v2.3.1
```

For the verifier, also add an entry to [CHANGELOG.md](packages/verifier/CHANGELOG.md).

Prereleases such as `2.4.0-beta.0` (`npm version prerelease --preid=beta -w ...`) are published under the `beta`
dist-tag, so normal installs keep getting the latest stable version.

A brand-new package must be published once by hand (`npm publish -w packages/<folder> --access public`). Then add a
trusted publisher for it on npmjs.com (this repo, workflow `release.yml`), and add its tag to `release.yml`.

## Security

To report a security problem, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

[MIT](LICENSE)
