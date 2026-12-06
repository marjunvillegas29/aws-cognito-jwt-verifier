// Fake Cognito user pool for tests: signs tokens and serves its keys, no AWS needed.
import type { TestFetch, TestTokenOptions, TestUserPool, TestUserPoolOptions } from "./types";

const ALG = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;

/** Creates a fake user pool with a fresh RSA key. */
export async function createTestUserPool(options: TestUserPoolOptions = {}): Promise<TestUserPool> {
  const userPoolId = options.userPoolId ?? "us-east-1_TestPool1";
  const clientId = options.clientId ?? "test-client-id";
  const region = userPoolId.split("_")[0] ?? "";
  const issuer = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
  const kid = crypto.randomUUID();

  const keys = await crypto.subtle.generateKey(
    { ...ALG, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ["sign", "verify"],
  );
  const { kty, n, e } = await crypto.subtle.exportKey("jwk", keys.publicKey);
  const jwks = { keys: [{ kty, n, e, kid, alg: "RS256", use: "sig" }] };

  const fetch: TestFetch = (url) => {
    const found = url === `${issuer}/.well-known/jwks.json`;
    return Promise.resolve({
      ok: found,
      status: found ? 200 : 404,
      json: () => Promise.resolve(found ? structuredClone(jwks) : {}),
    });
  };

  async function sign(payload: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
    const data = `${encodeJson({ alg: "RS256", kid, ...header })}.${encodeJson(payload)}`;
    const signature = await crypto.subtle.sign(ALG, keys.privateKey, new TextEncoder().encode(data));
    return `${data}.${toBase64Url(new Uint8Array(signature))}`;
  }

  function baseClaims(tokenUse: "access" | "id", o: TestTokenOptions): Record<string, unknown> {
    const now = Math.floor(Date.now() / 1000);
    return {
      sub: o.sub ?? crypto.randomUUID(),
      iss: issuer,
      token_use: tokenUse,
      auth_time: now,
      iat: now,
      exp: now + (o.expiresIn ?? 3600),
      jti: crypto.randomUUID(),
      ...(o.groups ? { "cognito:groups": o.groups } : {}),
    };
  }

  return {
    userPoolId,
    region,
    issuer,
    clientId,
    jwks,
    fetch,
    verifierOptions: { userPoolId, clientId, fetch },
    sign,
    accessToken: (o = {}) =>
      sign({
        ...baseClaims("access", o),
        client_id: clientId,
        username: o.username ?? "test-user",
        scope: o.scope ?? "aws.cognito.signin.user.admin",
        ...o.claims,
      }),
    idToken: (o = {}) =>
      sign({
        ...baseClaims("id", o),
        aud: clientId,
        "cognito:username": o.username ?? "test-user",
        ...(o.email ? { email: o.email, email_verified: true } : {}),
        ...o.claims,
      }),
  };
}

function encodeJson(value: unknown): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
