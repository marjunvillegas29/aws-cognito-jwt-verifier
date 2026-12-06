"use strict";
/**
 * Checks the built package against real tokens from a real Cognito user pool.
 * Not part of the published package.
 *
 * Usage (values are read from environment variables, so tokens don't end up in your shell history
 * if you set them with `read -s` or a .env loader):
 *
 *   COGNITO_REGION=ap-southeast-1 \
 *   COGNITO_USER_POOL_ID=ap-southeast-1_AbCdEfGhI \
 *   COGNITO_CLIENT_ID=your-app-client-id \
 *   ACCESS_TOKEN=eyJ... \
 *   ID_TOKEN=eyJ... \
 *   npm run check:real-token
 *
 * ACCESS_TOKEN and ID_TOKEN are each optional, but give at least one. Tokens must not be expired
 * (Cognito tokens last 1 hour by default).
 *
 * The script never prints the tokens themselves.
 */
const { CognitoJwtVerifier, JwtVerificationError } = require("../dist");

const env = process.env;
const missing = ["COGNITO_REGION", "COGNITO_USER_POOL_ID", "COGNITO_CLIENT_ID"].filter((name) => !env[name]);
if (missing.length > 0 || (!env.ACCESS_TOKEN && !env.ID_TOKEN)) {
  console.error(
    `Missing: ${[...missing, ...(!env.ACCESS_TOKEN && !env.ID_TOKEN ? ["ACCESS_TOKEN or ID_TOKEN"] : [])].join(", ")}`,
  );
  console.error("See the comment at the top of scripts/check-real-token.js for usage.");
  process.exit(2);
}

const base = { region: env.COGNITO_REGION, userPoolId: env.COGNITO_USER_POOL_ID };
const clientId = env.COGNITO_CLIENT_ID;
const verifier = new CognitoJwtVerifier();
let failures = 0;

async function expectValid(label, token, options) {
  try {
    const payload = await verifier.verify(token, options);
    const expiresIn = Math.round(payload.exp - Date.now() / 1000);
    console.log(`PASS  ${label}: sub=${payload.sub}, token_use=${payload.token_use}, expires in ${expiresIn}s`);
  } catch (err) {
    failures++;
    const reason = err instanceof JwtVerificationError ? `${err.reason} (${err.message})` : String(err);
    console.log(`FAIL  ${label}: ${reason}`);
    if (err instanceof JwtVerificationError && err.reason === "TokenExpired") {
      console.log("      The token has expired: sign in again to get a fresh one.");
    }
  }
}

async function expectRejected(label, token, options, reason) {
  try {
    await verifier.verify(token, options);
    failures++;
    console.log(`FAIL  ${label}: was accepted, expected ${reason}`);
  } catch (err) {
    if (err instanceof JwtVerificationError && err.reason === reason) {
      console.log(`PASS  ${label}: rejected with ${reason}`);
    } else {
      failures++;
      console.log(
        `FAIL  ${label}: expected ${reason}, got ${err instanceof JwtVerificationError ? err.reason : String(err)}`,
      );
    }
  }
}

function tamper(token) {
  const [h, p, s] = token.split(".");
  const payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  payload.sub = "someone-else";
  return `${h}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.${s}`;
}

(async () => {
  if (env.ACCESS_TOKEN) {
    const t = env.ACCESS_TOKEN;
    await expectValid("access token", t, { ...base, tokenUse: "access", clientId });
    await expectRejected(
      "access token used as an ID token",
      t,
      { ...base, tokenUse: "id", clientId },
      "InvalidTokenUse",
    );
    await expectRejected(
      "access token for another app client",
      t,
      { ...base, tokenUse: "access", clientId: "not-your-client" },
      "InvalidClientId",
    );
    await expectRejected(
      "access token with a changed payload",
      tamper(t),
      { ...base, tokenUse: "access", clientId },
      "InvalidSignature",
    );
    const legacy = JSON.parse(await verifier.checkJwt(t, base.region, base.userPoolId));
    if (legacy.status === true) console.log("PASS  legacy checkJwt() with the access token");
    else (failures++, console.log(`FAIL  legacy checkJwt() with the access token: ${legacy.message}`));
  }
  if (env.ID_TOKEN) {
    const t = env.ID_TOKEN;
    await expectValid("ID token", t, { ...base, tokenUse: "id", clientId });
    await expectRejected(
      "ID token used as an access token",
      t,
      { ...base, tokenUse: "access", clientId },
      "InvalidTokenUse",
    );
    await expectRejected(
      "ID token for another app client",
      t,
      { ...base, tokenUse: "id", clientId: "not-your-client" },
      "InvalidClientId",
    );
  }
  await expectRejected(
    "token checked against another user pool",
    env.ACCESS_TOKEN || env.ID_TOKEN,
    { region: base.region, userPoolId: `${base.region}_NotYourPool1`, tokenUse: null, clientId: null },
    "InvalidIssuer",
  );

  console.log(failures === 0 ? "\nAll checks passed against your real user pool." : `\n${failures} check(s) failed.`);
  process.exit(failures === 0 ? 0 : 1);
})();
