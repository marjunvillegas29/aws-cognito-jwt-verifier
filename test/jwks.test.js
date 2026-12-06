"use strict";
// Downloading and caching the user pool's public keys
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier } = require("../dist");
const { iss, key1, makeKeyCached, makeToken, mockFetch, switchableFetch, opts, rejectsWith } = require("./helpers");

test("caches the JWKS between calls", async () => {
  const f = mockFetch();
  const v = new CognitoJwtVerifier({ fetch: f });
  await Promise.all([v.verify(makeToken(), opts), v.verify(makeToken(), opts)]);
  await v.verify(makeToken(), opts);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0], `${iss}/.well-known/jwks.json`);
});

test("reports JWKS fetch failures", async () => {
  const v = new CognitoJwtVerifier({ fetch: async () => ({ ok: false, status: 500, json: async () => ({}) }) });
  await rejectsWith(v.verify(makeToken(), opts), "JwksFetchFailed");
});

test("one unusable key in the JWKS doesn't break the others", async () => {
  const broken = { kty: "RSA", kid: "broken", n: "", e: "" };
  const v = new CognitoJwtVerifier({ fetch: mockFetch([broken, key1.jwk]) });
  assert.equal((await v.verify(makeToken(), opts)).sub, "user");
});

test("waits before retrying after a failed download", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const f = switchableFetch();
  f.failing = true;
  const v = new CognitoJwtVerifier({ fetch: f });
  for (let i = 0; i < 50; i++) await rejectsWith(v.verify(makeToken(), opts), "JwksFetchFailed");
  assert.equal(f.calls, 1, "only one download attempt during the retry pause");

  t.mock.timers.tick(5_000);
  f.failing = false;
  await v.verify(makeToken(), opts);
  assert.equal(f.calls, 2, "retries once the pause is over");
});

test("unknown key IDs can't flood a failing endpoint", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const f = switchableFetch();
  const v = new CognitoJwtVerifier({ fetch: f });
  await v.verify(makeToken(), opts);
  t.mock.timers.tick(61_000); // past the unknown-kid refetch interval
  f.failing = true;
  for (let i = 0; i < 50; i++) {
    await rejectsWith(v.verify(makeToken({}, { key: makeKeyCached("rnd") }), opts), "InvalidKid");
  }
  assert.equal(f.calls, 2, "one initial download + one failed refresh");
  await v.verify(makeToken(), opts); // the known key still works
});

test("keeps using the old keys while a refresh fails, for at most 24 hours", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const f = switchableFetch();
  const v = new CognitoJwtVerifier({ fetch: f, jwksCacheTtlMs: 60_000 });
  await v.verify(makeToken(), opts);

  f.failing = true;
  t.mock.timers.tick(2 * 60_000); // cache expired, refresh fails
  await v.verify(makeToken(), opts);
  t.mock.timers.tick(12 * 60 * 60_000); // 12 hours of failures
  await v.verify(makeToken(), opts);

  t.mock.timers.tick(13 * 60 * 60_000); // more than 24 hours past expiry
  await rejectsWith(v.verify(makeToken(), opts), "JwksFetchFailed");

  f.failing = false;
  t.mock.timers.tick(5_000);
  await v.verify(makeToken(), opts); // recovers once the endpoint is back
});

test("downloads the keys without following redirects", async () => {
  let init;
  const v = new CognitoJwtVerifier({
    fetch: async (_url, i) => {
      init = i;
      return { ok: true, status: 200, json: async () => ({ keys: [key1.jwk] }) };
    },
  });
  await v.verify(makeToken(), opts);
  assert.equal(init.redirect, "error");
  assert.ok(init.signal, "has a timeout signal");
});

test("only uses keys meant for RS256 signatures", async () => {
  for (const [label, jwk, accepted] of [
    ["use: enc", { ...key1.jwk, use: "enc" }, false],
    ["alg: RS512", { ...key1.jwk, alg: "RS512" }, false],
    ["alg: PS256", { ...key1.jwk, alg: "PS256" }, false],
    ["no use or alg", { ...key1.jwk, use: undefined, alg: undefined }, true],
    ["use: sig, alg: RS256", key1.jwk, true],
  ]) {
    const v = new CognitoJwtVerifier({ fetch: mockFetch([jwk]) });
    const outcome = await v.verify(makeToken(), opts).then(
      () => "accepted",
      (e) => e.reason,
    );
    assert.equal(outcome, accepted ? "accepted" : "InvalidKid", label);
  }
});
