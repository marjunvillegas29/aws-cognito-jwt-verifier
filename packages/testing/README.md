# aws-cognito-jwt-verifier-testing

A fake Cognito user pool for your tests. It makes signed access and ID tokens that
[aws-cognito-jwt-verifier](https://www.npmjs.com/package/aws-cognito-jwt-verifier) accepts, with no AWS account and no network.

```sh
npm install --save-dev aws-cognito-jwt-verifier-testing
```

## Usage

```js
const { CognitoJwtVerifier } = require("aws-cognito-jwt-verifier");
const { createTestUserPool } = require("aws-cognito-jwt-verifier-testing");

const pool = await createTestUserPool();
const verifier = new CognitoJwtVerifier({ ...pool.verifierOptions, tokenUse: "access" });

const token = await pool.accessToken({ sub: "user-1", groups: ["admin"] });
const payload = await verifier.verify(token); // passes
```

In your app, build the verifier from settings so tests can pass `pool.verifierOptions` (it holds `userPoolId`, `clientId` and a fake `fetch`).

## Tokens

```js
await pool.accessToken({ scope: "orders/read" });
await pool.idToken({ email: "a@example.com" });
await pool.accessToken({ expiresIn: -60 }); // already expired
await pool.accessToken({ claims: { client_id: "other" } }); // any claim you want
await pool.sign({ any: "payload" }); // sign anything as-is
```

| Option      | Default                         | Notes                         |
| ----------- | ------------------------------- | ----------------------------- |
| `sub`       | random UUID                     |                               |
| `username`  | `"test-user"`                   |                               |
| `groups`    | none                            | sets `cognito:groups`         |
| `scope`     | `"aws.cognito.signin.user.admin"` | access token only           |
| `email`     | none                            | ID token only                 |
| `expiresIn` | `3600`                          | seconds; negative = expired   |
| `claims`    | none                            | extra claims, override others |

`createTestUserPool({ userPoolId, clientId })` takes an optional pool ID (default `us-east-1_TestPool1`) and client ID (default `test-client-id`).

**For tests only.** The keys live in memory and change every time.

## License

MIT
