"use strict";
// Shared fixtures for the tests: RSA keys, token builders and fake fetch implementations.
// Not a test file itself (only *.test.js files are run).
const assert = require("node:assert/strict");
const { generateKeyPairSync, sign } = require("node:crypto");
const { JwtVerificationError } = require("../dist");

const region = "ap-southeast-1";
const userPoolId = "ap-southeast-1_TestPool1";
const iss = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;

/** Default verify() options matching the tokens made by makeToken(). */
const opts = { region, userPoolId, tokenUse: "access", clientId: "client-a" };

/** A fresh RSA key pair, with its public half as a JWK like Cognito publishes. */
function makeKey(kid) {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return { kid, privateKey, jwk: { ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" } };
}

const key1 = makeKey("kid-1");
const key2 = makeKey("kid-2");

const keyCache = {};
/** Like makeKey(), but reuses the key for a given kid (key generation is slow). */
function makeKeyCached(kid) {
  return (keyCache[kid] ??= makeKey(kid));
}

function b64(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

/** A signed Cognito-style access token, valid for an hour. Override claims or the header as needed. */
function makeToken(claims = {}, { key = key1, header = {} } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64({ alg: "RS256", kid: key.kid, ...header });
  const p = b64({
    sub: "user",
    iss,
    token_use: "access",
    client_id: "client-a",
    iat: now,
    exp: now + 3600,
    ...claims,
  });
  const s = sign("RSA-SHA256", Buffer.from(`${h}.${p}`), key.privateKey).toString("base64url");
  return `${h}.${p}.${s}`;
}

/** A fetch that serves the given keys and records each requested URL in `.calls`. */
function mockFetch(keys = [key1.jwk, key2.jwk]) {
  const fn = async (url) => {
    fn.calls.push(url);
    return { ok: true, status: 200, json: async () => ({ keys }) };
  };
  fn.calls = [];
  return fn;
}

/** A fetch that can be switched between working and failing via `.failing`; counts `.calls`. */
function switchableFetch() {
  const fn = async () => {
    fn.calls++;
    if (fn.failing) throw new Error("endpoint down");
    return { ok: true, status: 200, json: async () => ({ keys: [key1.jwk] }) };
  };
  fn.calls = 0;
  fn.failing = false;
  return fn;
}

/** Asserts that the promise rejects with a JwtVerificationError of the given reason. */
async function rejectsWith(promise, reason) {
  await assert.rejects(promise, (err) => err instanceof JwtVerificationError && err.reason === reason);
}

module.exports = {
  region,
  userPoolId,
  iss,
  opts,
  makeKey,
  makeKeyCached,
  key1,
  key2,
  b64,
  makeToken,
  mockFetch,
  switchableFetch,
  rejectsWith,
};
