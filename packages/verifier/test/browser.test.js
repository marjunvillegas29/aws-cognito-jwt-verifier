"use strict";
// The library must run outside Node.js (browsers, edge runtimes): only web-standard globals.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { iss, key1, makeToken, opts } = require("./helpers");

const DIST = path.join(__dirname, "..", "dist");

/** Loads dist/index.js in a sandbox with only web-standard globals and a loader for dist's own files. */
function loadInBrowserLikeSandbox(fetch) {
  const sandbox = {
    crypto: globalThis.crypto,
    atob,
    btoa,
    TextEncoder,
    TextDecoder,
    AbortSignal,
    fetch,
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);

  const cache = new Map();
  function load(file) {
    if (cache.has(file)) return cache.get(file).exports;
    const module = { exports: {} };
    cache.set(file, module);
    const code = fs.readFileSync(file, "utf8");
    const fn = vm.runInContext(`(function (exports, require, module) {${code}\n})`, sandbox);
    fn(module.exports, (id) => requireFromDist(id, path.dirname(file)), module);
    return module.exports;
  }
  function requireFromDist(id, from) {
    if (!id.startsWith("./")) {
      throw new Error(`dist requires "${id}", which a browser can't load`);
    }
    return load(path.join(from, id.endsWith(".js") ? id : `${id}.js`));
  }
  return load(path.join(DIST, "index.js"));
}

test("the built code imports nothing but its own files", () => {
  for (const file of fs.readdirSync(DIST).filter((f) => f.endsWith(".js"))) {
    const code = fs.readFileSync(path.join(DIST, file), "utf8");
    const imports = [...code.matchAll(/require\("([^"]+)"\)/g)].map((m) => m[1]);
    for (const id of imports) {
      assert.ok(id.startsWith("./"), `${file} requires "${id}"`);
    }
    assert.doesNotMatch(code, /\bBuffer\b|\bprocess\./, `${file} uses a Node.js-only global`);
  }
});

test("verifies tokens with only web-standard globals (no require, Buffer or process)", async () => {
  const lib = loadInBrowserLikeSandbox(async () => ({
    ok: true,
    status: 200,
    json: async () => ({ keys: [key1.jwk] }),
  }));
  const v = new lib.CognitoJwtVerifier();

  const payload = await v.verify(makeToken(), opts);
  assert.equal(payload.sub, "user");

  const [h, , s] = makeToken().split(".");
  const forged = `${h}.${Buffer.from(JSON.stringify({ sub: "admin", iss })).toString("base64url")}.${s}`;
  await assert.rejects(v.verify(forged, opts), (e) => e.reason === "InvalidSignature");
  await assert.rejects(v.verify(makeToken({ exp: 1 }), opts), (e) => e.reason === "TokenExpired");

  const keys = await v.getPublicKey(iss);
  assert.match(keys["kid-1"].pem, /^-----BEGIN PUBLIC KEY-----\n/);
});
