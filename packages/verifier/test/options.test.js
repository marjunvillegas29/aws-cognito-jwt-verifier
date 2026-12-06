"use strict";
// Constructor option validation
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { CognitoJwtVerifier, JwtVerificationError } = require("../dist");
const { makeToken, mockFetch, opts, rejectsWith } = require("./helpers");

test("rejects option values that would silently disable checks", () => {
  const bad = {
    clockToleranceSec: [NaN, Infinity, -1, "30", null],
    maxTokenLength: [NaN, Infinity, 0, "16384"],
    jwksCacheTtlMs: [NaN, Infinity, -1, "3600000"],
    fetchTimeoutMs: [NaN, Infinity, 0, 2 ** 31, "5000"],
    fetch: ["https://example.com", 42],
  };
  for (const [name, values] of Object.entries(bad)) {
    for (const value of values) {
      assert.throws(
        () => new CognitoJwtVerifier({ fetch: mockFetch(), [name]: value }),
        (e) => e instanceof JwtVerificationError && e.reason === "InvalidConfiguration" && e.message.startsWith(name),
        `${name}=${String(value)} should be rejected`,
      );
    }
  }
  assert.throws(
    () => new CognitoJwtVerifier({ fetch: mockFetch(), clockToleranceSec: "30" }),
    /convert it with Number\(\)/,
  );
});

test("accepts valid option values, including 0", async () => {
  const v = new CognitoJwtVerifier({
    fetch: mockFetch(),
    clockToleranceSec: 0,
    jwksCacheTtlMs: 0,
    fetchTimeoutMs: 1000,
    maxTokenLength: 5000,
  });
  await v.verify(makeToken(), opts);
});

test("an expired token is never accepted because of the clock tolerance option", async () => {
  const yearAgo = Math.floor(Date.now() / 1000) - 365 * 86400;
  for (const tolerance of [0, 30, 300]) {
    const v = new CognitoJwtVerifier({ fetch: mockFetch(), clockToleranceSec: tolerance });
    await rejectsWith(v.verify(makeToken({ exp: yearAgo }), opts), "TokenExpired");
  }
});

test("verify() rejects tokenUse and clientId values that would reject every token", async () => {
  const f = mockFetch();
  const v = new CognitoJwtVerifier({ fetch: f });
  const bad = [
    { tokenUse: undefined },
    { tokenUse: "Access" },
    { tokenUse: "" },
    { clientId: undefined },
    { clientId: "" },
    { clientId: [] },
    { clientId: ["client-a", ""] },
    { clientId: ["client-a", 42] },
    { clientId: 42 },
  ];
  for (const override of bad) {
    await assert.rejects(
      v.verify(makeToken(), { ...opts, ...override }),
      (e) =>
        e instanceof JwtVerificationError &&
        e.reason === "InvalidConfiguration" &&
        /^(tokenUse|clientId) must be/.test(e.message),
      JSON.stringify(override),
    );
  }
  assert.equal(f.calls.length, 0, "configuration errors are reported before any key download");
});

test("verify() accepts every valid tokenUse and clientId form", async () => {
  const v = new CognitoJwtVerifier({ fetch: mockFetch() });
  for (const override of [
    { tokenUse: "access", clientId: "client-a" },
    { tokenUse: null, clientId: null },
    { tokenUse: "access", clientId: ["other", "client-a"] },
  ]) {
    await v.verify(makeToken(), { ...opts, ...override });
  }
});
