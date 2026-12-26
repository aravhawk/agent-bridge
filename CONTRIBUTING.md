# Contributing

This is a deliberately small, security-sensitive service, so changes favor
explicit checks and tests over features. Everyone taking part follows the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

You need Node.js 26.15.1 or newer within major 26, pnpm 11.29.0 (see
`engines` and `packageManager` in `package.json`) and Python 3.

```sh
pnpm install --frozen-lockfile --ignore-scripts
pnpm run typecheck             # strict TypeScript, tests and fixtures included
pnpm run typecheck:cloudflare  # the Cloudflare Worker sources
pnpm run build:cloudflare      # bundle the Worker locally (deploys nothing)
pnpm run compile:check         # clean emit to dist/ and load the emitted entry points
pnpm test                      # offline: no network, credentials or database
pnpm audit --audit-level moderate
python3 scripts/audit_repo.py  # secret/identifier audit of the index and Git history
```

These are the checks CI runs. CI also runs a Worker rollback qualification
against earlier commits (see `.github/workflows/ci.yml`); those tests are
skipped locally unless the baseline directories are set.

- The source is TypeScript that Node 26 runs directly by stripping types, so
  use only erasable syntax: no enums, namespaces or parameter properties.
- Vercel compiles at deploy time without type checking, so `pnpm run typecheck`
  is the gate. Keep `strict` and the other compiler checks on, and do not add
  `any`, `@ts-ignore` or `@ts-expect-error`.
- Dependency overrides and the install-script policy live in
  `pnpm-workspace.yaml`. Commit `pnpm-lock.yaml` with any dependency change.
- If you have [Gitleaks](https://github.com/gitleaks/gitleaks), also run
  `gitleaks git .`.

## Pull requests

- Keep each pull request focused, and describe the behavior change and its
  security reasoning.
- Add or update tests for every behavior change. Tests use in-memory stores,
  fake pools and fake transports; never use real tokens, endpoints or secrets.
- Preserve fail-closed behavior: new configuration must reject invalid input
  rather than guess a default, and no request value may select an issuer,
  destination, secret, peer or permission.
- **Compatibility mode** (`BRIDGE_PUBLIC_ORIGIN` unset) must keep producing the
  original deployment's exact wire contract; `test/compat-contract.test.ts`
  pins it. Generic deployments are exercised by
  `test/generic-deployment.test.ts` in a child process, because deployment
  identity is read once at startup.
- Keep dependencies minimal and pinned to exact versions.
- Do not commit `.env` files, reports, transcripts or message history; see
  `.gitignore`.

## Reporting security issues

Do not open a public issue or pull request for a vulnerability. Follow
[SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
