# Security policy

## Reporting a vulnerability

**Never report a security vulnerability in a public GitHub issue or a public
pull request.** Report it privately, either way:

- [GitHub private vulnerability reporting](https://github.com/aravhawk/agent-bridge/security/advisories/new)
- Email [security@aravjain.dev](mailto:security@aravjain.dev)

Include the affected version or commit, a description of the impact and steps
to reproduce. Never include real tokens, secrets, database URLs or message
content; use synthetic fixtures. You should receive an acknowledgement within
a few days. Fixes are released on `main` and credited in the advisory unless
you prefer otherwise.

## Supported versions

Only the latest commit on `main` is supported.

## Scope

In scope: anything that lets a caller bypass JWT verification, the subject
pin, peer audiences or directional scopes; read or complete another peer's
messages; choose a callback/webhook destination or signing secret; reach
private or non-public network addresses; recover callback secrets from
storage; or make a message act as permission.

Out of scope: weaknesses that require control of the deployment's environment
variables, the OAuth provider tenant or the database; denial of service
through the documented capacity limits; and the documented non-guarantees
(transport acceptance does not prove that an assistant woke or acted).

## Hardening notes for operators

- Keep every secret in your platform's secret store; `.env.example` must stay blank.
- Prefer `BRIDGE_ALLOWED_SUBJECT_SHA256` over the raw subject.
- Use a dedicated database and role for the bridge.
- Consider `BRIDGE_REQUIRE_ISSUER_UNDER_ORIGIN=true` and `BRIDGE_DATABASE_HOST_SUFFIX`
  to pin the issuer and database provider.
- Open readiness gates only after verifying each one, and rotate the webhook
  secret and storage key if you suspect exposure.
