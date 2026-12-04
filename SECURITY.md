# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 2.x | ✅ Security fixes |
| 1.x | ❌ No longer supported. Upgrade to 2.x. |

Version 1.x depends on old releases of `axios` and `jsonwebtoken` that have known vulnerabilities, and it has a bug that rejects tokens signed with the first key of a user pool.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report it privately through GitHub instead: open the repository's **Security** tab and click **Report a vulnerability**. Please include:

- the version you're using
- what the problem is and what an attacker could do with it
- the steps or code to reproduce it, if you have them

You should get a reply within 7 days. Once the problem is confirmed, a fix is released as soon as possible and the report is published as a GitHub security advisory, crediting you unless you'd rather stay anonymous.

## Scope

In scope: anything that makes `verify()` accept a token it should reject, or lets input from a token cause harm (for example, unbounded memory use or requests to unexpected hosts).

Out of scope:

- Problems caused by using the legacy `checkJwt()` API, or by passing `null` for `tokenUse` or `clientId`. Both behaviors are documented in the README.
- Revoked tokens being accepted until they expire. All local JWT verification works this way.
