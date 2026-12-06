// Fastify.
import type { CognitoJwtPayload } from "aws-cognito-jwt-verifier";
import { authenticate, checkOptions } from "./core";
import type { CognitoAuthOptions } from "./types";

/** The parts of a Fastify request the hook uses. */
export interface FastifyLikeRequest {
  headers: { authorization?: string | undefined };
  user?: unknown;
}

/** The parts of a Fastify reply the hook uses. */
export interface FastifyLikeReply {
  code(status: number): FastifyLikeReply;
  headers(values: Record<string, string>): FastifyLikeReply;
  send(body: unknown): FastifyLikeReply;
}

export function cognitoAuth(
  options: CognitoAuthOptions,
): (request: FastifyLikeRequest, reply: FastifyLikeReply) => Promise<FastifyLikeReply | undefined> {
  checkOptions(options);
  return async (request, reply) => {
    const result = await authenticate(request.headers.authorization, options);
    if (result.ok) {
      request.user = result.user;
      return undefined;
    }
    return reply.code(result.status).headers(result.headers).send({ error: result.error });
  };
}

/** The verified user set by cognitoAuth(), typed. Throws if the hook didn't run. */
export function getUser(request: FastifyLikeRequest): CognitoJwtPayload {
  if (request.user === undefined) throw new Error("getUser: cognitoAuth() did not run for this request");
  return request.user as CognitoJwtPayload;
}
