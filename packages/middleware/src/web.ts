// Web standard Request / Response: Next.js, Remix, SvelteKit, Bun, Deno, Cloudflare Workers.
import type { CognitoJwtPayload } from "aws-cognito-jwt-verifier";
import { authenticate, checkOptions } from "./core";
import type { AuthResult, CognitoAuthOptions } from "./types";

export function withCognitoAuth<Args extends unknown[]>(
  options: CognitoAuthOptions,
  handler: (request: Request, user: CognitoJwtPayload, ...args: Args) => Response | Promise<Response>,
): (request: Request, ...args: Args) => Promise<Response> {
  checkOptions(options);
  return async (request, ...args) => {
    const result = await authenticateRequest(request, options);
    return result.ok ? handler(request, result.user, ...args) : errorResponse(result);
  };
}

/** Checks the request's Bearer token. Use errorResponse() to answer when `ok` is false. */
export function authenticateRequest(request: Request, options: CognitoAuthOptions): Promise<AuthResult> {
  return authenticate(request.headers.get("Authorization"), options);
}

/** The JSON error response for a failed authenticateRequest(). */
export function errorResponse(result: Extract<AuthResult, { ok: false }>): Response {
  return new Response(JSON.stringify({ error: result.error }), {
    status: result.status,
    headers: { ...result.headers, "Content-Type": "application/json" },
  });
}
