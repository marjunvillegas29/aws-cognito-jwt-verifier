"use strict";
// verify(): accepts valid tokens and rejects invalid ones
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier } = require("../dist");
const { iss, key2, makeKey, b64, makeToken, mockFetch, opts, rejectsWith } = require("./helpers");

test("accepts a valid token signed with the FIRST key in the JWKS (v1 bug)", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const payload = await v.verify(makeToken(), opts);
  assert.equal(payload.sub, "user");
});

test("accepts a token signed with another key", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  assert.equal((await v.verify(makeToken({}, { key: key2 }), opts)).sub, "user");
});

test("rejects expired tokens", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  await rejectsWith(v.verify(makeToken({ exp: Math.floor(Date.now() / 1000) - 10 }), opts), "TokenExpired");
});

test("honours clock tolerance", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch(), clockToleranceSec: 60 });
  await v.verify(makeToken({ exp: Math.floor(Date.now() / 1000) - 10 }), opts);
});

test("rejects tampered payloads", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const [h, , s] = makeToken().split(".");
  const forged = `${h}.${b64({ sub: "admin", iss, token_use: "access", client_id: "client-a", exp: 9999999999 })}.${s}`;
  await rejectsWith(v.verify(forged, opts), "InvalidSignature");
});

test("rejects alg none / HS256", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  await rejectsWith(v.verify(makeToken({}, { header: { alg: "none" } }), opts), "UnsupportedAlgorithm");
  await rejectsWith(v.verify(makeToken({}, { header: { alg: "HS256" } }), opts), "UnsupportedAlgorithm");
});

test("rejects wrong issuer, unknown kid, token_use and client id", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  await rejectsWith(v.verify(makeToken({ iss: "https://evil.example" }), opts), "InvalidIssuer");
  await rejectsWith(v.verify(makeToken({}, { key: makeKey("kid-x") }), opts), "InvalidKid");
  await rejectsWith(v.verify(makeToken({ token_use: "id", aud: "client-a" }), opts), "InvalidTokenUse");
  await rejectsWith(v.verify(makeToken({ client_id: "client-b" }), opts), "InvalidClientId");
});

test("checks aud for ID tokens", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const idOpts = { ...opts, tokenUse: "id", clientId: ["client-a", "client-c"] };
  await v.verify(makeToken({ token_use: "id", aud: "client-c", client_id: undefined }), idOpts);
  await rejectsWith(v.verify(makeToken({ token_use: "id", aud: "client-z" }), idOpts), "InvalidClientId");
});

test("rejects garbage and bad configuration", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  await rejectsWith(v.verify("not-a-jwt", opts), "MalformedToken");
  await rejectsWith(v.verify("a.b.c", opts), "MalformedToken");
  await rejectsWith(v.verify(makeToken(), { ...opts, region: "evil.com/x?" }), "InvalidConfiguration");
  await rejectsWith(v.verify(makeToken(), { ...opts, userPoolId: "../../x" }), "InvalidConfiguration");
});

test("requires the claims every Cognito token has: token_use, sub and iat", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const anyToken = { ...opts, tokenUse: null, clientId: null };
  for (const claims of [
    { token_use: undefined },
    { token_use: "refresh" },
    { token_use: 1 },
    { sub: undefined },
    { sub: 123 },
    { iat: undefined },
    { iat: "1700000000" },
  ]) {
    await assert.rejects(
      v.verify(makeToken(claims), anyToken),
      (e) => e.reason === "MalformedToken",
      JSON.stringify(claims),
    );
  }
  const payload = await v.verify(makeToken(), anyToken);
  assert.equal(typeof payload.sub, "string");
  assert.equal(typeof payload.iat, "number");
  assert.ok(["access", "id"].includes(payload.token_use));
});
