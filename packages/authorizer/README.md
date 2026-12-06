# aws-cognito-jwt-lambda-authorizer

An API Gateway Lambda authorizer for AWS Cognito tokens, in three lines. Works with REST APIs, HTTP APIs and WebSocket
APIs. Built on [aws-cognito-jwt-verifier](https://www.npmjs.com/package/aws-cognito-jwt-verifier).

```sh
npm install aws-cognito-jwt-verifier aws-cognito-jwt-lambda-authorizer
```

## Why use it

API Gateway has a built-in Cognito authorizer, but it can't do everything:

|                                             | Built-in Cognito authorizer | This package |
| ------------------------------------------- | --------------------------- | ------------ |
| REST APIs                                   | yes                         | yes          |
| HTTP APIs                                   | yes (JWT authorizer)        | yes          |
| WebSocket APIs                              | **no**                      | yes          |
| Only allow some Cognito groups (`admin`)    | **no**                      | yes          |
| Check the app client of an access token     | REST APIs: **no**           | yes          |
| Required scopes                             | yes                         | yes          |
| User's claims passed to your Lambda         | REST APIs: yes              | yes          |

- **Three lines of code.** No policy documents or event parsing to write yourself.
- **Right answers.** 401 for a missing, invalid or expired token, 403 for a valid token without the right group or scope.
- **Safe with caching.** API Gateway caches the result per token; the policy covers the whole stage, so a cached answer
  never blocks the same user on another route.
- **Fast.** Cognito's keys are downloaded once and reused while the Lambda stays warm.
- **Zero dependencies, TypeScript types included.**

## Usage

```js
// authorizer.js
const { CognitoJwtVerifier } = require("aws-cognito-jwt-verifier");
const { cognitoAuthorizer } = require("aws-cognito-jwt-lambda-authorizer");

const verifier = new CognitoJwtVerifier({
  userPoolId: "ap-southeast-1_AbCdEfGhI",
  tokenUse: "access",
  clientId: "your-app-client-id",
});

exports.handler = cognitoAuthorizer({ verifier });
```

Only for admins:

```js
exports.handler = cognitoAuthorizer({ verifier, groups: ["admin"] });
```

Create the verifier outside the handler, as above, so its key cache is reused between calls.

## Setting it up in API Gateway

| API type      | Authorizer setup                                                                                    |
| ------------- | --------------------------------------------------------------------------------------------------- |
| REST API      | Type **TOKEN** (token source `Authorization`) or **REQUEST** (identity source header `Authorization`) |
| HTTP API      | Payload format **2.0**, **simple responses** turned on, identity source `$request.header.Authorization` |
| WebSocket API | On `$connect`, type **REQUEST**. Send the token as the `Authorization` header or as `?token=` in the URL |

The token can be sent as `Bearer <token>` or on its own. The `?token=` URL parameter is accepted only for WebSocket
connects, because browsers can't set headers on a WebSocket. Everywhere else it is ignored, since URLs end up in logs.

## Responses

| Result                                         | REST / WebSocket API         | HTTP API                     | Client gets |
| ---------------------------------------------- | ---------------------------- | ---------------------------- | ----------- |
| Valid token                                    | `Allow` policy + context     | `isAuthorized: true` + context | your API  |
| No token, invalid, expired, wrong client       | throws `"Unauthorized"`      | throws `"Unauthorized"`      | 401         |
| Valid token, not in `groups` or missing scope  | `Deny` policy                | `isAuthorized: false`        | 403         |
| Cognito's keys can't be downloaded             | throws the error             | throws the error             | 500         |

## Reading the user in your Lambda

The token's claims are passed in the authorizer context. API Gateway only allows flat values, so lists like
`cognito:groups` become comma-separated strings (`"admin,staff"`).

```js
// REST and WebSocket APIs
const { sub, username } = event.requestContext.authorizer;
const groups = event.requestContext.authorizer["cognito:groups"]?.split(",") ?? [];

// HTTP APIs
const { sub, username } = event.requestContext.authorizer.lambda;
```

## Options

| Option           | Required | Description                                                       |
| ---------------- | -------- | ----------------------------------------------------------------- |
| `verifier`       | yes      | A `CognitoJwtVerifier`                                            |
| `groups`         | no       | The user must be in at least one of these Cognito groups, else 403 |
| `requiredScopes` | no       | Scopes the token must have (all of them), else 403                |

## Testing

Use [aws-cognito-jwt-tester](https://www.npmjs.com/package/aws-cognito-jwt-tester) to make tokens in your tests, with no
AWS needed:

```js
const pool = await createTestUserPool();
const verifier = new CognitoJwtVerifier({ ...pool.verifierOptions, tokenUse: "access" });
const handler = cognitoAuthorizer({ verifier });

const token = await pool.accessToken({ groups: ["admin"] });
await handler({ type: "TOKEN", authorizationToken: `Bearer ${token}`, methodArn: "arn:aws:execute-api:..." });
```

## License

MIT
