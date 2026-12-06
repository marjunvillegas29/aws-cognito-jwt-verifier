"use strict";
// verify() defaults in the constructor, preload(), and HTTP status on errors
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier, JwtVerificationError } = require("../dist");
const { iss, userPoolId, makeToken, mockFetch, rejectsWith, switchableFetch } = require("./helpers");

const defaults = { userPoolId, tokenUse: "access", clientId: "client-a" };
const poolB = "us-east-1_PoolB2";
const issB = `https://cognito-idp.us-east-1.amazonaws.com/${poolB}`;

function rejectsConfig(fn) {
  return assert.rejects(fn, (e) => e instanceof JwtVerificationError && e.reason === "InvalidConfiguration");
}

// --- Defaults -------------------------------------------------------------------

test("verify(token) uses the defaults given to the constructor", async () => {
  const v = new CognitoJwtVerifier({ ...defaults, fetch: mockFetch() });
  assert.equal((await v.verify(makeToken())).sub, "user");
  await rejectsWith(v.verify(makeToken({ client_id: "other" })), "InvalidClientId");
});

test("options passed to verify() override the defaults for that call only", async () => {
  const v = new CognitoJwtVerifier({ ...defaults, fetch: mockFetch() });
  const idToken = makeToken({ token_use: "id", aud: "client-a", client_id: undefined });

  await rejectsWith(v.verify(idToken), "InvalidTokenUse");
  await v.verify(idToken, { tokenUse: "id" });
  await v.verify(makeToken({ iss: issB }), { userPoolId: poolB });
  await rejectsWith(v.verify(makeToken({ iss: issB })), "InvalidIssuer"); // defaults unchanged
  await v.verify(makeToken({ scope: "orders/read" }), { requiredScopes: "orders/read" });
});

test("an option set to undefined in verify() doesn't erase the default", async () => {
  const v = new CognitoJwtVerifier({ ...defaults, fetch: mockFetch() });
  await v.verify(makeToken(), { userPoolId: undefined, tokenUse: undefined, clientId: undefined });
});

test("defaults can be partial; the rest is then required in verify()", async () => {
  const v = new CognitoJwtVerifier({ userPoolId, fetch: mockFetch() });
  await rejectsConfig(v.verify(makeToken()));
  await v.verify(makeToken(), { tokenUse: "access", clientId: "client-a" });
});

test("invalid defaults throw in the constructor, when the app starts", () => {
  for (const bad of [
    { userPoolId: "not-a-pool" },
    { userPoolId: [] },
    { region: 42 },
    { region: "us-east-1", userPoolId },
    { tokenUse: "Access" },
    { clientId: [] },
    { requiredScopes: "a b" },
  ]) {
    assert.throws(
      () => new CognitoJwtVerifier({ fetch: mockFetch(), ...bad }),
      (e) => e instanceof JwtVerificationError && e.reason === "InvalidConfiguration",
      JSON.stringify(bad),
    );
  }
});

test("verify() rejects options that aren't an object", async () => {
  const v = new CognitoJwtVerifier({ ...defaults, fetch: mockFetch() });
  await rejectsConfig(v.verify(makeToken(), null));
  await rejectsConfig(v.verify(makeToken(), "access"));
});

test("legacy checkJwt() ignores the verify() defaults", async () => {
  const v = new CognitoJwtVerifier({ ...defaults, requiredScopes: "admin", fetch: mockFetch() });
  // No scope, ID token, other client: all fine for checkJwt(), as in v1.x.
  const token = makeToken({ token_use: "id", aud: "x", client_id: undefined });
  const result = JSON.parse(await v.checkJwt(token, "ap-southeast-1", userPoolId));
  assert.equal(result.status, true);
});

// --- preload() ------------------------------------------------------------------

test("preload() downloads the keys once, so verify() needs no download", async () => {
  const f = mockFetch();
  const v = new CognitoJwtVerifier({ ...defaults, userPoolId: [userPoolId, poolB], fetch: f });
  await v.preload();
  assert.deepEqual(f.calls.sort(), [`${iss}/.well-known/jwks.json`, `${issB}/.well-known/jwks.json`].sort());

  await v.verify(makeToken());
  await v.verify(makeToken({ iss: issB }));
  assert.equal(f.calls.length, 2, "no extra downloads after preload()");
});

test("preload(userPoolId) loads the given pools instead of the defaults", async () => {
  const f = mockFetch();
  const v = new CognitoJwtVerifier({ fetch: f });
  await v.preload([poolB]);
  assert.deepEqual(f.calls, [`${issB}/.well-known/jwks.json`]);
});

test("preload() fails fast on a wrong setup or an unreachable endpoint", async () => {
  await rejectsConfig(new CognitoJwtVerifier({ fetch: mockFetch() }).preload()); // no pool configured
  await rejectsConfig(new CognitoJwtVerifier({ fetch: mockFetch() }).preload("not-a-pool"));

  const down = switchableFetch();
  down.failing = true;
  await rejectsWith(new CognitoJwtVerifier({ ...defaults, fetch: down }).preload(), "JwksFetchFailed");
});

// --- HTTP status ----------------------------------------------------------------

test("err.status gives the HTTP status to answer with", async () => {
  const v = new CognitoJwtVerifier({ ...defaults, fetch: mockFetch() });
  const statusOf = (promise) =>
    promise.then(
      () => "accepted",
      (e) => e.status,
    );

  assert.equal(await statusOf(v.verify("garbage")), 401);
  assert.equal(await statusOf(v.verify(makeToken({ exp: 1 }))), 401);
  assert.equal(await statusOf(v.verify(makeToken({ client_id: "other" }))), 401);
  assert.equal(await statusOf(v.verify(makeToken(), { requiredScopes: "admin" })), 403);
  assert.equal(await statusOf(v.verify(makeToken(), { tokenUse: "Access" })), 500);

  const down = switchableFetch();
  down.failing = true;
  assert.equal(await statusOf(new CognitoJwtVerifier({ ...defaults, fetch: down }).verify(makeToken())), 503);

  // Every reason maps to one of the four statuses.
  for (const reason of ["MalformedToken", "InvalidSignature", "TokenNotYetValid", "InvalidKid", "InvalidIssuer"]) {
    assert.equal(new JwtVerificationError(reason, "x").status, 401, reason);
  }
});
