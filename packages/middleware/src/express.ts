// Express, NestJS, Connect and plain Node http.
import type { CognitoJwtPayload } from "aws-cognito-jwt-verifier";
import { authenticate, checkOptions } from "./core";
import type { CognitoAuthOptions } from "./types";

/** The parts of a Node request the middleware uses. */
export interface NodeRequest {
  headers: { authorization?: string | undefined };
  user?: unknown;
}

/** The parts of a Node response the middleware uses. */
export interface NodeResponse {
  statusCode: number;
  setHeader(name: string, value: string): unknown;
  end(body: string): unknown;
}

export function cognitoAuth(
  options: CognitoAuthOptions,
): (req: NodeRequest, res: NodeResponse, next: (err?: unknown) => void) => void {
  checkOptions(options);
  return (req, res, next) => {
    authenticate(req.headers.authorization, options).then((result) => {
      if (result.ok) {
        req.user = result.user;
        next();
        return;
      }
      res.statusCode = result.status;
      for (const [name, value] of Object.entries(result.headers)) res.setHeader(name, value);
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: result.error }));
    }, next);
  };
}

/** The verified user set by cognitoAuth(), typed. Throws if the middleware didn't run. */
export function getUser(req: NodeRequest): CognitoJwtPayload {
  if (req.user === undefined) throw new Error("getUser: cognitoAuth() did not run for this request");
  return req.user as CognitoJwtPayload;
}
