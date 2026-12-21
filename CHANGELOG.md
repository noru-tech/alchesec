# Changelog

All notable changes to `alchesec` are documented in this file.

## [0.2.1] - 2026-12-21

### Fixed
- Eliminated false positives in `alchesec verify` (`attack-path`) on stateless public-site stacks (stacks with zero stateful stores, zero secrets, and zero unguarded internal lateral edges) by emitting `noProtectedAssetExposure`.
- Eliminated $2^n$ state-space blowup on multi-worker stateless stacks (reducing 4,096 explored states to 1 state).
- Synced terminal pretty-reporter banner version and normalized `packages/cli/package.json` metadata (`bin`, `repository.url`) for clean npm publishing.

## [0.2.0] - 2026-12-21

### Added
- `alchesec verify`: Opt-in formal model checking powered by [TLA-ts](https://tla-ts.com) (`tla` optional peer dependency) that compiles any Alchemy `InfraGraph` into self-contained `.tla.ts` state machines for multi-hop attack-path reachability (`alchemy-attack-path.tla.ts`) and concurrent deploy/rollback state-lock safety (`alchemy-lifecycle.tla.ts`).
- `--emit-tla [dir|-]` and `--no-exec` flags to synthesize `.tla.ts` specs with zero additional dependencies, plus `--model attack-path|lifecycle|all` and `pretty`/`json`/`markdown` reporting with counterexample traces mapped back to Alchemy resources, file/line spans, and SOC 2 / ISO 27001 / CWE controls.
- MCP tool `verify_alchemy_stack` (via `handleMcpRequestAsync` in the stdio MCP server).
- Internal formal TLA-ts specs in `specs/autofix-engine.tla.ts` (315 distinct states) and `specs/policy-and-suppression.tla.ts` (80 distinct states), verified in CI via `bun run verify:specs`.

### Changed
- Redesigned `docs/assets/social-card.svg` (`social-card.png`), `docs/assets/demo.svg`, and the live browser playground (`apps/playground/`) in a restrained Linear/Apple obsidian monochrome aesthetic.
- Synced CLI, MCP, SARIF 2.1.0, JSON, and Noru evidence tool versions to `0.2.0`.

## [0.1.5] - 2026-12-20

### Added
- `ALC-SEC-003`: Detects hardcoded fallback secrets in `process.env.* ?? "..."` / `||` and `Config.withDefault(...)` (exempting non-secret identifiers like `_KID` / `_KEY_ID`).
- `ALC-SEC-004`: Flags plaintext external `http://` URLs in production Alchemy resource properties (excluding local/internal/invalid domains).
- `ALC-STATE-005`: Proactively warns (with safe `--fix`) when an Alchemy repository's `.gitignore` does not exclude `.alchemy/`.
- `ALC-TLS-001`: Flags disabled TLS verification (`rejectUnauthorized: false` or `sslmode=disable`) in Alchemy stacks and database connections.

### Fixed
- Recognized Alchemy v2 `.pipe(retain())` / `.pipe(Alchemy.retain())` deletion protection in `ALC-RES-001` and `CF-D1-001`.
- Exempted AWS/OIDC IAM claim keys (`token.actions.githubusercontent.com:*`, `accounts.google.com:*`, etc.) from `ALC-SEC-001`.
- Skipped `test/`, `tests/`, `__tests__/`, and `fixtures/` directories during automatic repo discovery so synthetic test harnesses are not flagged as production stacks.
- Scoped `ALC-IAM-001` ReadWrite → ReadOnly narrowing to Alchemy v2 Effect bindings (avoiding false positives on Alchemy v1 Cloudflare Worker `bindings` objects).

## [0.1.4] - 2026-12-20

### Added
- Exported Effect-compatible deploy-time policy guardrails directly as `alchesec/policy` from the published `alchesec` package.
- Added root `action.yml` (`uses: noru-tech/alchesec@v1`) for GitHub Marketplace compatibility alongside `action/action.yml`.
- Added 1280×640 OpenGraph / Social Preview card (`docs/assets/social-card.png`) and OG/Twitter metadata on the browser playground.
- Aligned repository with `noru-tech` open-source standards: OpenSSF Scorecard workflow, SHA-pinned workflow actions, Dependabot, `KNOWN-LIMITATIONS.md`, `llms.txt`, `CODE_OF_CONDUCT.md`, `CODEOWNERS`, issue/PR templates, and release checksums + CycloneDX SBOM + GitHub artifact attestations.

## [0.1.3] - 2026-12-20

### Changed
- Enabled tokenless npm OIDC Trusted Publishing with Sigstore provenance in `.github/workflows/release.yml`.

## [0.1.2] - 2026-12-20

### Fixed
- Used absolute raw GitHub URL for `docs/assets/demo.svg` and rewrote relative `README.md` links to absolute GitHub URLs during CLI bundling so images and links render cleanly on npmjs.com.

## [0.1.1] - 2026-12-20

### Added
- Support for curried Alchemy v2 class declarations (`class Api extends Cloudflare.Worker<Api>()(...)`).
- Expanded `RESOURCE_CATALOG` for `Cloudflare.DurableObject`, `Cloudflare.Queues.Queue`, `Cloudflare.Hyperdrive.Connection`, `Cloudflare.Website.*`, `AWS.RDS.Aurora`, `AWS.ECS.Task`, `AWS.Website.*`, and `GCP.BigQuery.*`.
- Real Alchemy v2 binding helpers (`D1.QueryDatabase`, `KV.ReadWriteNamespace`, `Firestore.ReadWriteDatabase`, `Queues.WriteQueue`, `PubSub.WriteTopic`).
- `forceDestroy: true` detection on stateful resources in `ALC-RES-001`.

### Fixed
- Recognized nested `compatibility: { date }` in `CF-WKR-002` and conditional dev-local/prod-remote `stateStore` callbacks in `ALC-STATE-003`.
- Coalesced multi-property safe AST autofixes targeting the same object literal.

## [0.1.0] - 2026-12-20

### Added
- Initial release with 46 security & compliance rules across Alchemy Core, Cloudflare, AWS, and GCP mapped to SOC 2, ISO/IEC 27001:2022, and CWE.
- Tier 1 `oxc-parser` AST extractor, Tier 2 `--deep` TypeScript Compiler API binding analyzer, `.alchemy/state/*.json` secret hygiene scanner, and blast-radius diff engine.
- Built-in stdio MCP server (`alchesec mcp`), SARIF 2.1.0 / Noru compliance evidence / Markdown PR reporters, and 100% client-side browser playground.
