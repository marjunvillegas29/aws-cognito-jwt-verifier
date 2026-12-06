"use strict";
// The authorizer with the event shapes API Gateway sends, and tokens from the tester package.
const { test, before } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier } = require("aws-cognito-jwt-verifier");
const { createTestUserPool } = require("aws-cognito-jwt-tester");
const { cognitoAuthorizer } = require("../dist");

const methodArn = "arn:aws:execute-api:us-east-1:123456789012:abc123/prod/GET/orders";
const wholeStage = "arn:aws:execute-api:us-east-1:123456789012:abc123/prod/*";

let pool, verifier, tokens;

before(async () => {
  pool = await createTestUserPool();
  verifier = new CognitoJwtVerifier({ ...pool.verifierOptions, tokenUse: "access" });
  tokens = {
    admin: await pool.accessToken({ sub: "admin-1", groups: ["admin", "staff"], scope: "orders/read" }),
    user: await pool.accessToken({ sub: "user-1" }),
    expired: await pool.accessToken({ expiresIn: -60 }),
  };
});

const unauthorized = (promise) => assert.rejects(promise, { message: "Unauthorized" });
const effectOf = (response) => response.policyDocument.Statement[0].Effect;

test("REST TOKEN authorizer: allows a valid token for the whole stage", async () => {
  const handler = cognitoAuthorizer({ verifier });
  const res = await handler({ type: "TOKEN", authorizationToken: `Bearer ${tokens.admin}`, methodArn });

  assert.equal(res.principalId, "admin-1");
  assert.deepEqual(res.policyDocument.Statement, [
    { Action: "execute-api:Invoke", Effect: "Allow", Resource: wholeStage },
  ]);
  assert.equal(res.context.sub, "admin-1");
  assert.equal(res.context["cognito:groups"], "admin,staff"); // arrays become comma-separated
  assert.equal(res.context.token_use, "access");

  // The bare token, without "Bearer ", works too.
  assert.equal(effectOf(await handler({ type: "TOKEN", authorizationToken: tokens.user, methodArn })), "Allow");
});

test("REST TOKEN authorizer: 401 for missing, invalid or expired tokens", async () => {
  const handler = cognitoAuthorizer({ verifier });
  for (const authorizationToken of ["", "Bearer ", "garbage", `Bearer ${tokens.expired}`, "Bearer a b"]) {
    await unauthorized(handler({ type: "TOKEN", authorizationToken, methodArn }));
  }
});

test("groups and scopes: a valid token without access gets a Deny (403)", async () => {
  const admins = cognitoAuthorizer({ verifier, groups: ["admin"] });
  assert.equal(effectOf(await admins({ type: "TOKEN", authorizationToken: tokens.admin, methodArn })), "Allow");
  const denied = await admins({ type: "TOKEN", authorizationToken: tokens.user, methodArn });
  assert.equal(effectOf(denied), "Deny");
  assert.equal(denied.context, undefined, "no user details on a Deny");

  const writers = cognitoAuthorizer({ verifier, requiredScopes: "orders/write" });
  assert.equal(effectOf(await writers({ type: "TOKEN", authorizationToken: tokens.admin, methodArn })), "Deny");
});

test("REST REQUEST authorizer: reads the Authorization header, any case", async () => {
  const handler = cognitoAuthorizer({ verifier });
  const res = await handler({ type: "REQUEST", methodArn, headers: { authorization: `Bearer ${tokens.admin}` } });
  assert.equal(effectOf(res), "Allow");
  await unauthorized(handler({ type: "REQUEST", methodArn, headers: {} }));
  await unauthorized(handler({ type: "REQUEST", methodArn, headers: null }));
  // ?token= is only for WebSocket connects; tokens in URLs end up in logs.
  await unauthorized(handler({ type: "REQUEST", methodArn, queryStringParameters: { token: tokens.admin } }));
});

test("HTTP API (payload 2.0): simple responses", async () => {
  const handler = cognitoAuthorizer({ verifier, groups: ["admin"] });
  const event = (token) => ({
    version: "2.0",
    type: "REQUEST",
    routeArn: methodArn,
    headers: token ? { authorization: `Bearer ${token}` } : {},
  });

  const res = await handler(event(tokens.admin));
  assert.equal(res.isAuthorized, true);
  assert.equal(res.context.sub, "admin-1");
  assert.deepEqual(await handler(event(tokens.user)), { isAuthorized: false }); // 403
  await unauthorized(handler(event(null))); // 401
});

test("WebSocket $connect: token from the Authorization header or ?token=", async () => {
  const handler = cognitoAuthorizer({ verifier });
  const connect = (extra) => ({
    type: "REQUEST",
    methodArn: "arn:aws:execute-api:us-east-1:123456789012:ws123/prod/$connect",
    requestContext: { eventType: "CONNECT" },
    ...extra,
  });

  const res = await handler(connect({ queryStringParameters: { token: tokens.admin } }));
  assert.equal(effectOf(res), "Allow");
  assert.equal(res.policyDocument.Statement[0].Resource, "arn:aws:execute-api:us-east-1:123456789012:ws123/prod/*");
  assert.equal(effectOf(await handler(connect({ headers: { Authorization: `Bearer ${tokens.admin}` } }))), "Allow");
  await unauthorized(handler(connect({ queryStringParameters: { token: tokens.expired } })));
  await unauthorized(handler(connect({})));
});

test("when Cognito's keys can't be downloaded, the error is thrown (API Gateway answers 500)", async () => {
  const down = new CognitoJwtVerifier({
    ...pool.verifierOptions,
    tokenUse: "access",
    fetch: async () => ({ ok: false, status: 500, json: async () => ({}) }),
  });
  const handler = cognitoAuthorizer({ verifier: down });
  await assert.rejects(handler({ type: "TOKEN", authorizationToken: tokens.admin, methodArn }), {
    reason: "JwksFetchFailed",
  });
});

test("wrong settings throw when the authorizer is created", () => {
  for (const bad of [undefined, {}, { verifier: {} }, { verifier, groups: [] }, { verifier, groups: "admin" }]) {
    assert.throws(() => cognitoAuthorizer(bad), TypeError, JSON.stringify(bad));
  }
});
