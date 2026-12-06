// Hono (Node, Bun, Deno, Cloudflare Workers).
import type { CognitoJwtPayload } from "aws-cognito-jwt-verifier";
import type { MiddlewareHandler } from "hono";
import { authenticate, checkOptions } from "./core";
import type { CognitoAuthOptions } from "./types";

/** Hono env with the verified user: `c.get("user")`. */
export interface CognitoEnv {
  Variables: { user: CognitoJwtPayload };
}

export function cognitoAuth(options: CognitoAuthOptions): MiddlewareHandler<CognitoEnv> {
  checkOptions(options);
  return async (c, next) => {
    const result = await authenticate(c.req.header("Authorization"), options);
    if (!result.ok) return c.json({ error: result.error }, result.status, result.headers);
    c.set("user", result.user);
    await next();
    return undefined;
  };
}
