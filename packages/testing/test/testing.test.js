"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier } = require("aws-cognito-jwt-verifier");
const { createTestUserPool } = require("../dist");

test("access tokens pass the real verifier", async () => {
  const pool = await createTestUserPool();
  const verifier = new CognitoJwtVerifier({ ...pool.verifierOptions, tokenUse: "access" });

  const token = await pool.accessToken({ sub: "user-1", groups: ["admin"], scope: "orders/read" });
  const payload = await verifier.verify(token, { requiredScopes: "orders/read" });

  assert.equal(payload.sub, "user-1");
  assert.deepEqual(payload["cognito:groups"], ["admin"]);
  assert.equal(payload.client_id, pool.clientId);
});

test("ID tokens pass the real verifier", async () => {
  const pool = await createTestUserPool({ userPoolId: "eu-west-1_Abc123", clientId: "my-app" });
  const verifier = new CognitoJwtVerifier({ ...pool.verifierOptions, tokenUse: "id" });

  const payload = await verifier.verify(await pool.idToken({ email: "a@example.com" }));
  assert.equal(payload.aud, "my-app");
  assert.equal(payload.email, "a@example.com");
  assert.equal(payload.iss, "https://cognito-idp.eu-west-1.amazonaws.com/eu-west-1_Abc123");
});

test("expired and wrong tokens are rejected", async () => {
  const pool = await createTestUserPool();
  const other = await createTestUserPool();
  const verifier = new CognitoJwtVerifier({ ...pool.verifierOptions, tokenUse: "access" });
  const reason = (p) =>
    p.then(
      () => "accepted",
      (e) => e.reason,
    );

  assert.equal(await reason(verifier.verify(await pool.accessToken({ expiresIn: -10 }))), "TokenExpired");
  assert.equal(await reason(verifier.verify(await pool.idToken())), "InvalidTokenUse");
  assert.equal(await reason(verifier.verify(await other.accessToken())), "InvalidKid"); // signed by another key
  assert.equal(
    await reason(verifier.verify(await pool.accessToken({ claims: { client_id: "x" } }))),
    "InvalidClientId",
  );
});

test("fetch only serves the pool's JWKS URL", async () => {
  const pool = await createTestUserPool();
  const res = await pool.fetch(`${pool.issuer}/.well-known/jwks.json`);
  assert.equal(res.ok, true);
  assert.deepEqual(await res.json(), pool.jwks);
  assert.equal((await pool.fetch("https://example.com")).status, 404);
});
