"use strict";
// Each adapter, run inside the real framework, with tokens from the testing package.
const { test, before } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier } = require("aws-cognito-jwt-verifier");
const { createTestUserPool } = require("aws-cognito-jwt-tester");
const { authenticate } = require("../dist");

let pool, verifier, tokens;

before(async () => {
  pool = await createTestUserPool();
  verifier = new CognitoJwtVerifier({ ...pool.verifierOptions, tokenUse: "access" });
  tokens = {
    admin: await pool.accessToken({ sub: "admin-1", groups: ["admin"], scope: "orders/read" }),
    user: await pool.accessToken({ sub: "user-1" }),
    expired: await pool.accessToken({ expiresIn: -60 }),
  };
});

const bearer = (token) => ({ authorization: `Bearer ${token}` });

/** Calls each case and checks status, body and WWW-Authenticate. `call(headers)` returns a fetch-like Response. */
async function checkCases(call) {
  let res = await call(bearer(tokens.admin));
  assert.equal(res.status, 200);
  assert.equal((await res.json()).sub, "admin-1");

  res = await call({});
  assert.equal(res.status, 401);
  assert.deepEqual(await res.json(), { error: "Unauthorized" });
  assert.equal(res.headers.get("www-authenticate"), "Bearer");

  res = await call(bearer(tokens.expired));
  assert.equal(res.status, 401);
  assert.equal(res.headers.get("www-authenticate"), 'Bearer error="invalid_token"');

  res = await call({ authorization: "Basic abc" });
  assert.equal(res.status, 401);

  res = await call(bearer(tokens.user)); // valid token, but not in the admin group
  assert.equal(res.status, 403);
  assert.deepEqual(await res.json(), { error: "Forbidden" });
  assert.equal(res.headers.get("www-authenticate"), 'Bearer error="insufficient_scope"');
}

test("express", async () => {
  const express = require("express");
  const { cognitoAuth, getUser } = require("../dist/express");
  const app = express();
  app.get("/me", cognitoAuth({ verifier, groups: ["admin"] }), (req, res) => {
    res.json(getUser(req));
  });

  const server = app.listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  try {
    const url = `http://localhost:${server.address().port}/me`;
    await checkCases((headers) => fetch(url, { headers }));
  } finally {
    server.close();
  }
});

test("fastify", async () => {
  const fastify = require("fastify")();
  const { cognitoAuth, getUser } = require("../dist/fastify");
  fastify.get("/me", { preHandler: cognitoAuth({ verifier, groups: ["admin"] }) }, async (request) => getUser(request));

  await checkCases(async (headers) => {
    const res = await fastify.inject({ method: "GET", url: "/me", headers });
    return new Response(res.body, { status: res.statusCode, headers: res.headers });
  });
  await fastify.close();
});

test("hono", async () => {
  const { Hono } = require("hono");
  const { cognitoAuth } = require("../dist/hono");
  const app = new Hono();
  app.get("/me", cognitoAuth({ verifier, groups: ["admin"] }), (c) => c.json(c.get("user")));

  await checkCases((headers) => app.request("/me", { headers }));
});

test("web (Next.js route handlers and others)", async () => {
  const { withCognitoAuth } = require("../dist/web");
  const GET = withCognitoAuth({ verifier, groups: ["admin"] }, (request, user) => Response.json(user));

  await checkCases((headers) => GET(new Request("http://localhost/me", { headers })));
});

test("requiredScopes answers 403 when a scope is missing", async () => {
  const result = await authenticate(`Bearer ${tokens.admin}`, { verifier, requiredScopes: "orders/write" });
  assert.equal(result.ok, false);
  assert.equal(result.status, 403);
  assert.equal((await authenticate(`Bearer ${tokens.admin}`, { verifier, requiredScopes: "orders/read" })).ok, true);
});

test("without groups, any valid token passes", async () => {
  const result = await authenticate(`bearer ${tokens.user}`, { verifier }); // scheme is case-insensitive
  assert.equal(result.ok, true);
  assert.equal(result.user.sub, "user-1");
});

test("a verifier that can't download keys gives 503", async () => {
  const down = new CognitoJwtVerifier({
    ...pool.verifierOptions,
    tokenUse: "access",
    fetch: async () => ({ ok: false, status: 500, json: async () => ({}) }),
  });
  const result = await authenticate(`Bearer ${tokens.user}`, { verifier: down });
  assert.equal(result.status, 503);
  assert.deepEqual(result.headers, {});
});

test("wrong settings throw when the middleware is created", () => {
  const { cognitoAuth } = require("../dist/express");
  for (const bad of [undefined, {}, { verifier: {} }, { verifier, groups: [] }, { verifier, groups: "admin" }]) {
    assert.throws(() => cognitoAuth(bad), TypeError, JSON.stringify(bad));
  }
});
