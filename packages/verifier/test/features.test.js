"use strict";
// Several user pools and required scopes
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier, JwtVerificationError } = require("../dist");
const { iss, userPoolId, makeToken, mockFetch, opts, rejectsWith } = require("./helpers");

const poolB = "us-east-1_PoolB2";
const issB = `https://cognito-idp.us-east-1.amazonaws.com/${poolB}`;
const poolC = "eu-west-1_PoolC3";
const issC = `https://cognito-idp.eu-west-1.amazonaws.com/${poolC}`;

async function rejectsConfig(promise, field) {
  await assert.rejects(
    promise,
    (e) => e instanceof JwtVerificationError && e.reason === "InvalidConfiguration" && e.message.includes(field),
  );
}

// --- Several user pools -------------------------------------------------------

test("accepts tokens from any of several user pools, downloading each pool's own keys", async () => {
  const f = mockFetch();
  const v = new CognitoJwtVerifier({ fetch: f });
  const both = { ...opts, region: undefined, userPoolId: [userPoolId, poolB] };

  assert.equal((await v.verify(makeToken(), both)).iss, iss);
  assert.equal((await v.verify(makeToken({ iss: issB }), both)).iss, issB);
  await rejectsWith(v.verify(makeToken({ iss: issC }), both), "InvalidIssuer");

  assert.deepEqual(f.calls.sort(), [`${iss}/.well-known/jwks.json`, `${issB}/.well-known/jwks.json`].sort());
});

test("region is optional: it is read from the user pool ID", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  await v.verify(makeToken(), { userPoolId, tokenUse: "access", clientId: "client-a" });
});

test("rejects invalid user pool settings", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  for (const override of [
    { userPoolId: [] },
    { userPoolId: undefined },
    { userPoolId: [userPoolId, ""] },
    { userPoolId: "not-a-pool" },
  ]) {
    await assert.rejects(
      v.verify(makeToken(), { ...opts, ...override }),
      (e) => e.reason === "InvalidConfiguration",
      JSON.stringify(override),
    );
  }
  // region given but different from the pool's own region
  await rejectsConfig(v.verify(makeToken(), { ...opts, region: "us-east-1" }), "region does not match");
  await rejectsConfig(v.verify(makeToken(), { ...opts, userPoolId: [userPoolId, poolB] }), "region does not match");
});

// --- Required scopes ----------------------------------------------------------

test("requiredScopes: the token must have every listed scope", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const token = makeToken({ scope: "orders/read orders/write openid" });

  await v.verify(token, { ...opts, requiredScopes: "orders/read" });
  await v.verify(token, { ...opts, requiredScopes: ["orders/read", "orders/write"] });
  await rejectsWith(v.verify(token, { ...opts, requiredScopes: ["orders/read", "admin"] }), "InvalidScope");
  await rejectsWith(v.verify(token, { ...opts, requiredScopes: "orders" }), "InvalidScope"); // no partial matches
  await rejectsWith(v.verify(makeToken(), { ...opts, requiredScopes: "orders/read" }), "InvalidScope"); // no scope
  await rejectsWith(
    v.verify(makeToken({ token_use: "id", aud: "client-a" }), { ...opts, tokenUse: "id", requiredScopes: "openid" }),
    "InvalidScope",
  ); // ID tokens have no scope claim
});

test("rejects invalid requiredScopes values", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  for (const requiredScopes of ["", [], ["a", ""], "a b", 42]) {
    await rejectsConfig(v.verify(makeToken(), { ...opts, requiredScopes }), "requiredScopes");
  }
});
