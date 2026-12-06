"use strict";
// Hardening against hostile tokens
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier } = require("../dist");
const { region, userPoolId, makeToken, mockFetch, opts, rejectsWith } = require("./helpers");

test("each token has exactly one valid spelling", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const token = makeToken();
  await v.verify(token, opts);
  const [h, p, s] = token.split(".");
  const variants = [
    token + "!!",
    token + "=",
    `${h}.${p}.${s.slice(0, -4)} ${s.slice(-4)}`,
    `${h}.${p}.${s.slice(0, -4)}+${s.slice(-4)}`,
    ` ${token}`,
    `${h}.${p}=.${s}`,
  ];
  // Flip the spare low bits of the last signature character: same bytes, different text.
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = alphabet.indexOf(s.at(-1));
  const spareBits = s.length % 4 === 2 ? 0b1111 : s.length % 4 === 3 ? 0b11 : 0;
  for (let bits = 1; bits <= spareBits; bits++) {
    const sibling = `${h}.${p}.${s.slice(0, -1)}${alphabet[last ^ bits]}`;
    variants.push(sibling);
  }
  for (const variant of variants) {
    await rejectsWith(v.verify(variant, opts), "MalformedToken");
  }
});

test("rejects tokens longer than maxTokenLength before decoding", async () => {
  const f = mockFetch();
  const v = new CognitoJwtVerifier({ fetch: f });
  const huge = makeToken({}, { header: { kid: "a".repeat(20000) } });
  await assert.rejects(v.verify(huge, opts), (e) => e.reason === "MalformedToken" && e.message === "Token too large");
  assert.equal(f.calls.length, 0);
  const small = new CognitoJwtVerifier({ fetch: mockFetch(), maxTokenLength: 100 });
  await rejectsWith(small.verify(makeToken(), opts), "MalformedToken");
});

test("error messages never repeat values from the token", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  const evil = "<script>alert(1)</script>\nFAKE LOG LINE";
  const cases = [
    makeToken({}, { header: { kid: evil } }),
    makeToken({}, { header: { alg: evil } }),
    makeToken({ iss: evil }),
    makeToken({ token_use: evil }),
    makeToken({ client_id: evil }),
  ];
  for (const token of cases) {
    await assert.rejects(v.verify(token, opts), (e) => !e.message.includes("script") && !e.message.includes("FAKE"));
    const legacy = JSON.parse(await v.checkJwt(token, region, userPoolId));
    assert.ok(!legacy.message.includes("script"), legacy.message);
  }
});

test("rejects tokens with a crit header", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  for (const crit of [["exp"], [], "b64"]) {
    await assert.rejects(
      v.verify(makeToken({}, { header: { crit } }), opts),
      (e) => e.reason === "MalformedToken" && e.message === "Unsupported crit header",
    );
  }
});
