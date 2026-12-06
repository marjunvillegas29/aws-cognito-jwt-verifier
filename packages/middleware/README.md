# aws-cognito-jwt-middleman

Protect your API routes with AWS Cognito tokens. One line per route, for Express, Fastify, Hono, Next.js and more.
Built on [aws-cognito-jwt-verifier](https://www.npmjs.com/package/aws-cognito-jwt-verifier).

```sh
npm install aws-cognito-jwt-verifier aws-cognito-jwt-middleman
```

## Why use it

- **One line per route.** It reads the `Authorization: Bearer <token>` header, verifies the token and gives you the
  user. No more copy-pasted auth code.
- **Right answers out of the box.** `401` for a missing, invalid or expired token, `403` when the user lacks a group or
  scope, `503` when Cognito can't be reached, with the standard `WWW-Authenticate` header.
- **Group checks built in.** `groups: ["admin"]` lets in only users of that Cognito group.
- **Many frameworks, one package.** Express, NestJS, Fastify, Hono, Next.js, Remix, SvelteKit, Bun, Deno, Cloudflare
  Workers.
- **Safe errors.** Responses never include token details, only `{ "error": "Unauthorized" }`.
- **Zero dependencies, TypeScript types included.**

## Setup

Create one verifier for your app and share it:

```js
const { CognitoJwtVerifier } = require("aws-cognito-jwt-verifier");

const verifier = new CognitoJwtVerifier({
  userPoolId: "ap-southeast-1_AbCdEfGhI",
  tokenUse: "access",
  clientId: "your-app-client-id",
});
```

## Express (also NestJS, Connect, plain Node)

```js
const { cognitoAuth, getUser } = require("aws-cognito-jwt-middleman/express");

app.get("/me", cognitoAuth({ verifier }), (req, res) => {
  res.json(getUser(req)); // same as req.user, but typed
});

app.delete("/users/:id", cognitoAuth({ verifier, groups: ["admin"] }), deleteUser);
```

## Fastify

```js
const { cognitoAuth, getUser } = require("aws-cognito-jwt-middleman/fastify");

app.get("/me", { preHandler: cognitoAuth({ verifier }) }, async (request) => getUser(request));
```

## Hono

```js
import { cognitoAuth } from "aws-cognito-jwt-middleman/hono";

app.get("/me", cognitoAuth({ verifier }), (c) => c.json(c.get("user")));
```

## Next.js, Remix, SvelteKit, Bun, Deno, Cloudflare Workers

For anything that uses the standard `Request` and `Response`:

```js
// app/api/me/route.js (Next.js)
import { withCognitoAuth } from "aws-cognito-jwt-middleman/web";

export const GET = withCognitoAuth({ verifier }, (request, user) => Response.json(user));
```

Need more control, for example in Next.js `middleware.js`?

```js
import { authenticateRequest, errorResponse } from "aws-cognito-jwt-middleman/web";

const result = await authenticateRequest(request, { verifier });
if (!result.ok) return errorResponse(result);
// result.user is the verified user
```

## Other frameworks

`authenticate()` takes the `Authorization` header and returns the user or the response to send:

```js
const { authenticate } = require("aws-cognito-jwt-middleman");

const result = await authenticate(ctx.get("Authorization"), { verifier }); // e.g. Koa
if (result.ok) ctx.state.user = result.user;
else {
  ctx.status = result.status;
  ctx.set(result.headers);
  ctx.body = { error: result.error };
}
```

## Options

| Option           | Required | Description                                                         |
| ---------------- | -------- | ------------------------------------------------------------------- |
| `verifier`       | yes      | A `CognitoJwtVerifier`                                              |
| `groups`         | no       | The user must be in at least one of these Cognito groups, else 403 |
| `requiredScopes` | no       | Scopes the token must have (all of them), else 403                  |

Wrong options throw a `TypeError` when the middleware is created, so mistakes show up when the app starts.

## Responses

| Status | When                                                     | Body                                  |
| ------ | -------------------------------------------------------- | ------------------------------------- |
| 401    | no token, not `Bearer`, invalid, expired, wrong client   | `{ "error": "Unauthorized" }`         |
| 403    | valid token, but not in `groups` or missing a scope      | `{ "error": "Forbidden" }`            |
| 500    | the verifier is set up wrong                             | `{ "error": "Internal Server Error" }` |
| 503    | Cognito's keys couldn't be downloaded, retry later       | `{ "error": "Service Unavailable" }`  |

## Testing

Use [aws-cognito-jwt-tester](https://www.npmjs.com/package/aws-cognito-jwt-tester) to make tokens in
your tests, with no AWS needed:

```js
const pool = await createTestUserPool();
const verifier = new CognitoJwtVerifier({ ...pool.verifierOptions, tokenUse: "access" });
const token = await pool.accessToken({ groups: ["admin"] });
```

## License

MIT
