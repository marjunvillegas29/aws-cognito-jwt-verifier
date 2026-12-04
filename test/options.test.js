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
