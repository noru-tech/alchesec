# Changelog

All notable changes to `alchesec` are documented in this file.

## [0.4.0] - 2026-12-22

### Added
- **Coverage notice:** scans now say how many resources were not checked because alchesec has no rules for their type, and which types they are. Shown in the pretty and markdown reports, and included in JSON, Noru evidence, and MCP output. It does not affect the exit code.

### Fixed
- **`--fix` for `ALC-IAM-001`** wrote binding names that do not exist (`ReadOnlyBucket`). It now narrows both the binding and its layer to `ReadBucket` / `ReadBucketBinding`, and leaves files with several such bindings to you.
- **`--fix` for `ALC-RES-001` and `CF-D1-001` on Alchemy v1** wrote unsupported props. It now sets `delete: false`, which the rules also accept as protection.
- **`--fix --unsafe-fixes` for `ALC-SEC-002`** writes `Config.Redacted(...)` with its import on Alchemy v2 (it wrote `Config.redacted`, which Effect 4 does not have). On v1 it only edits `bindings`, because `env` does not accept secrets.
- **`--fix` with several fixes that each add an import** no longer discards every fix in the file.
- **`Alchesec.guard` on Alchemy v2 stacks:** accepts a resolved stack (`yield* Stack`), whose `resources` is a record; previously it crashed. Resource types, removal policies, `Redacted` props, and values unknown until deployment are understood, and the stage defaults to the stack's own. Passing something without `resources` is an error instead of a pass.
- **`include` / `exclude` config** now take effect (they were ignored) in `scan`, `diff`, `analyze-plan`, and `verify`. Patterns that leave nothing to scan exit with code 2.
- **`diff --base`** works when the target is a subfolder of the repository; previously every resource looked new. Base files are now analyzed one by one instead of as one merged file, and a bad git ref exits with code 2.
- **`CF-WKR-001`** recognizes the Alchemy v2 `domain` prop and `workersDev: { enabled }`.
- **`--fail-on` no longer fails open:** severities are matched case-insensitively, `--fail-on=<severity>` is supported, and an unrecognized or missing severity (CLI flag, config `failOn` / rule `severity`, or `Alchesec.guard`) is an error (CLI exit code 2) instead of silently passing the gate.
- **`alchesec init`:** the generated config no longer imports the unpublished `@alchesec/core` package. Existing configs that import `defineConfig` from it now load, as do `.ts` configs on Node.js 20.
- **`--fix` output on current Alchemy v2:** Worker, S3, DynamoDB, Lambda, and Firestore fixes now emit the props `@alchemy.run/*` accepts (e.g. `compatibility: { date }`, `versioning: "Enabled"`, `encryption: { sseAlgorithm }`), and the matching rules recognize those props. On Alchemy v2, `GCP-GCS-001` only fixes `uniformBucketLevelAccess`, because the bucket has no `publicAccessPrevention` prop.
- **`--fix` edits:** existing properties are updated or merged instead of duplicated, and config passed as a variable is left alone instead of gaining extra call arguments.
- **`analyze-plan` on Alchemy v2:** parses real `alchemy plan` output (`[Db] delete`, with timestamps, colors, `--detailed`, bindings, and namespaces) and looks up resource types in source and state. Previously no change was recognized, so destructive plans passed. Deletions of resources with no known type are reported as medium.
- **`analyze-plan` no longer fails open:** input that is not a plan, or that announces more deletes or replaces than could be read, exits with code 2.
- **Alchemy v2 state files:** reads `resourceType` / `logicalId`, so a removed database is critical instead of medium; reports plaintext `{"__redacted__": ...}` secrets (`ALC-STATE-002`); reads files sealed by `StateEncryption`; and ignores action rows, stack outputs, and other `.alchemy/` JSON when comparing resources.
- **State vs. source diff:** honors `--stage`, `retain` / `protect` removal policies, and IDs still present in source, so uncataloged resource types are not reported as deleted.
- **`diff` and `analyze-plan` load `alchesec.config.ts`**, including `ignore`, `failOn`, and `preset`.

## [0.3.3] - 2026-12-21

### Fixed
- **Cloudflare Access guard detection (#27):** Recognized Worker `access: { policies }` and `Cloudflare.Access.Application` as authentication guards in `ALC-PATH-001` and `alchesec verify`, while still flagging permissive (`everyone`, wildcard email domain, `bypass`) or empty policies in `CF-ACC-001` / `ALC-PATH-001`.
- **D1 & Alchemy v2 deletion protection (#28):** Recognized `.pipe(protect())` and `.pipe(retain())` (excluding `false` arguments) on D1 databases and other stateful resources in `CF-D1-001` / `ALC-RES-001`, and updated Alchemy v2 autofix to emit `.pipe(protect())` with an `alchemy/RemovalPolicy` import instead of invalid `{ deletionProtection: true }`.
- **Cloudflare encrypted remote state (#29):** Recognized `Cloudflare.state()` / `Cloudflare.StateStore()` (including aliased and named imports) as encrypted at rest in `ALC-STATE-004`.
- **Dynamic prod `workers.dev` guards (`CF-WKR-001`):** Recognized `url: !isProd`, `url: stage !== "prod"`, `url: isProd ? false : true`, and `url: isDev` alongside conditional custom-domain spreads (`...(isProd ? { domains: [...] } : {})`) without false-positiving in production.

## [0.3.2] - 2026-12-21

### Added
- **App-layer authentication declarations for `verify` & `scan`:**
  - `authenticatedEntrypoints` option in `alchesec.config.ts` (`string | { resourceId, reason, stages? }`, supporting wildcards like `"Service*"`).
  - Inline source annotations: `// alchesec-auth: <reason>` (line-adjacent) and `// alchesec-auth ServiceApi, ServiceApp: <reason>` (named targets, including cross-file and data-driven `Effect.forEach` loops).
  - CLI `--authenticated <id1,id2>` flag (repeatable) and MCP `verify_alchemy_stack` `authenticatedEntrypoints` parameter + `model: "iam-escalation"` enum + `alchesec.config.ts` loading.
  - All declared app-layer auth assumptions are printed transparently in `alchesec verify` (`pretty`, `markdown`, and `json`) output for auditability.
- **Defense-in-depth formal modeling:**
  - `attack-path` prioritizes unauthenticated public entrypoints and their directly bound runtime identities so declaring auth on some services never drops genuinely unguarded sibling services (e.g. a public scanner) from the 12-resource budget.
  - `iam-escalation` models defense-in-depth post-auth workload compromise (`compromiseAuthenticatedWorkload_*`), ensuring `noDeployIdentityTakeover` continues to catch runtime-to-deploy privilege escalation even when public services enforce app-layer auth.

## [0.3.1] - 2026-12-21

### Added
- 3 new GCP production rules (75 → 78 total): `GCP-AR-001` (Artifact Registry public access & removal protection), `GCP-SM-001` (Secret Manager removal protection & unencrypted secret payloads), and `GCP-IAP-001` (admin backend IAP + `invokerIamDisabled: false` + `gcp-sa-iap` invoker verification).
- Enhanced `GCP-NET-004` to flag Cloud NAT routers sharing one NAT gateway/IP between untrusted/sandbox and core/DMZ subnets.
- Dedicated `iam-escalation` (`alchemy-iam-escalation.tla.ts`) model in `alchesec verify` (`--model iam-escalation`, also included in `all`) so `noDeployIdentityTakeover` is proved/disproved with its full multi-hop trace independently of `noUnauthenticatedDataCompromise`.
- Stage-aware extraction (`--stage <stage>`): binds `settings` from project `STAGES` config maps and evaluates stage-conditional `connectorProjectId` IAM filtering.

### Fixed
- Never defer exported module builders (e.g., short `export const registry = (settings, accounts) => ...`) in `deferredHelperNodes`.
- Fixed out-of-stack state bucket IAM bindings (`StateBucketObjectAdminInfraPlan`) falsely attaching to declared buckets in `gcp-graph.ts`.
- Expanded array-filtering helper loops (e.g. `declaredSecretIds(settings)` wrapping `SECRET_IDS.filter(...)`) and `Array.includes(...)` conditionals inside loops, and exempted secret-container identifier keys (`secretId`, `secretName`, `secretRef`) from `ALC-SEC-001`.
- Made `noUnauthenticatedDataCompromise` TLA-ts remediation wording cloud-agnostic (Workers / Cloud Run / Lambda).

## [0.3.0] - 2026-12-21

### Added
- **25 new production GCP rules (50 → 75 total rules):**
  - Cloud Run (`GCP-RUN-001`..`005`): `*.run.app` WAF bypass (`INGRESS_TRAFFIC_ALL` / missing `defaultUriDisabled`), Direct VPC Egress (`ALL_TRAFFIC`), Gen2/scaling/resource bounds, plaintext container env secrets, and shared runtime Service Account workload-isolation auditing.
  - IAM & Workload Identity Federation (`GCP-IAM-003`..`006`, `GCP-WIF-001`..`002`): dangerous project-wide runtime roles, multi-hop transitive SA-to-deploy takeover detection, custom reader role auditing, static SA key detection, WIF `attributeCondition`, and broad repository WIF principalSet scoping.
  - Edge / TLS / WAF / CDN (`GCP-LB-001`..`003`, `GCP-WAF-001`..`002`, `GCP-CDN-001`): SSL policy (`TLS_1_2` + `RESTRICTED`), HTTP→HTTPS redirect, TLS 0-RTT replay protection, Cloud Armor WAF attachment/logging, preview-mode / throttle-shadowing / RE2 capturing group checks, and CDN security response headers.
  - VPC / NAT / SQL / Storage / Scheduler (`GCP-NET-001`..`004`, `GCP-SQL-002`..`003`, `GCP-GCS-003`, `GCP-SCHED-001`).
- **Full `@alchemy.run/gcp` v2 resource catalog & GCP resource/SA-impersonation graph** (`packages/analyzer-ast/src/catalog.ts`, `gcp-graph.ts`), including `Run.Service`/`Job`, `IAM.*`, `SQL.*`, `SecretManager.*`, `ArtifactRegistry.*`, `Compute.*`, `CertificateManager.*`, `CloudScheduler.Job`, and companion custom providers (`BucketSettings`, `SqlInstanceSettings`, `ServerlessBackendService`, `ProjectAuditConfigs`, `CustomRole`, `SqlJob`).
- **General AST extractor upgrades:** object & array spread resolution (`...POSTGRES`, `...BUCKET_BASE`, conditional spreads, `as const` unwrapping), data-driven `Effect.forEach` / `for..of` expansion with static `if` guards, `RemovalPolicy.protect()` / helper combinator / stack-level removal policy tracking, and upward monorepo `.git`/`.gitignore` resolution.
- **TLA-ts formal takeover invariant (`noDeployIdentityTakeover`)** in `alchesec verify` to detect multi-hop `Public Service -> Runtime SA -> Intermediate SA -> Deploy SA` paths.

### Fixed
- Eliminated false positives on modern `@alchemy.run/gcp` v2 stacks across `GCP-SQL-001` (`ipConfiguration.ipv4Enabled: false` + `sslMode: "ENCRYPTED_ONLY"`), `ALC-RES-001` (`deletionProtectionEnabled`, `RemovalPolicy.protect()`), `GCP-GCS-001`/`002` (CDN buckets, ephemeral `deleteAfterDays`, soft-delete), `GCP-IAM-001` (CDN `legacyObjectReader`), `GCP-FN-001`/`002` (`Run.Service`, `invokerIamDisabled`, `template.serviceAccount`), `GCP-LOG-001` (`ProjectAuditConfigs`), `ALC-SEC-001` (public `*_ACCESS_KEY_ID` `AKIA*` identifiers), named remote `state({ bucketName })`, and non-imported local `function alchemy(...)` helpers.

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
