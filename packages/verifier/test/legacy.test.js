"use strict";
// v1.x API: checkJwt() and getPublicKey()
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier } = require("../dist");
const { region, userPoolId, iss, key1, makeKey, makeToken, mockFetch, rejectsWith } = require("./helpers");

test("legacy checkJwt() keeps the v1 JSON string format", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const ok = JSON.parse(await v.checkJwt(makeToken(), region, userPoolId));
  assert.equal(ok.status, true);
  assert.equal(ok.code, 200);
  assert.equal(ok.message, "Congrats! Your token is valid");
  assert.equal(ok.data.sub, "user");

  const expired = JSON.parse(await v.checkJwt(makeToken({ exp: 1 }), region, userPoolId));
  assert.deepEqual(expired, { status: false, code: 401, message: "TokenExpiredError" });

  const bad = JSON.parse(await v.checkJwt("nope", region, userPoolId));
  assert.deepEqual(bad, { status: false, code: 401, message: "Not a valid JWT Token" });

  const kid = JSON.parse(await v.checkJwt(makeToken({}, { key: makeKey("zzz") }), region, userPoolId));
  assert.equal(kid.message, "Invalid kid");
});

test("legacy getPublicKey() returns every key with a PEM", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const keys = await v.getPublicKey(iss);
  assert.deepEqual(Object.keys(keys).sort(), ["kid-1", "kid-2"]);
  assert.match(keys["kid-1"].pem, /^-----BEGIN PUBLIC KEY-----/);
});

test("getPublicKey() only fetches Cognito issuer URLs", async () => {
  const f = mockFetch();
  const v = new CognitoJwtVerifier({ fetch: f });
  for (const url of [
    "http://169.254.169.254/latest",
    `http://cognito-idp.${region}.amazonaws.com/${userPoolId}`,
    `https://cognito-idp.${region}.amazonaws.com.evil.com/${userPoolId}`,
    `https://cognito-idp.${region}.amazonaws.com/${userPoolId}/../x`,
    `https://evil.com/?https://cognito-idp.${region}.amazonaws.com/${userPoolId}`,
    123,
  ]) {
    await rejectsWith(v.getPublicKey(url), "InvalidConfiguration");
  }
  assert.equal(f.calls.length, 0);
  await v.getPublicKey(iss);
  assert.equal(f.calls.length, 1);
});

test("getPublicKey() is safe with a kid named __proto__", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch([{ ...key1.jwk, kid: "__proto__" }]) });
  const keys = await v.getPublicKey(iss);
  assert.equal(Object.getPrototypeOf(keys), Object.prototype);
  assert.deepEqual(Object.keys(keys), ["__proto__"]);
});
