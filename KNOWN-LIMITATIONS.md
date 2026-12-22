# Known Limitations

What `alchesec` does not do, what static analysis cannot prove, and where its evidence stops.

## What `alchesec` Deliberately Does Not Do

- **It makes no cloud API calls and requires no cloud credentials.** Findings reflect your TypeScript code, `.alchemy/state/*.json` snapshots, and optional piped `alchemy plan` output—not live drift in AWS, Cloudflare, or GCP consoles.
- **It calls no LLM and sends zero telemetry.** Every rule is deterministic and reproducible offline.
- **It does not certify SOC 2 or ISO 27001 compliance.** Compliance control mappings (`CC6.1`, `A.8.24`, etc.) provide structured technical evidence for a scanned Alchemy stack, not a substitute for an auditor's assessment or organizational controls.
- **It does not replace SAST/DAST for application business logic** (SQL injection inside arbitrary user functions, SSRF, XSS). It focuses on infrastructure hardening, Effect resource bindings, secrets/state hygiene, and cloud exposure.

## Static Analysis Boundaries

- **Dynamic runtime configuration:** Properties computed dynamically at runtime (from remote APIs, complex conditionals, or external JSON files) cannot always be evaluated statically in Tier 1/Tier 2. Use `alchesec/policy` (`Alchesec.guard(...)`) for deploy-time evaluation of resolved runtime properties.
- **Inter-procedural handler analysis:** Tier 1 (`oxc-parser`) inspects single-file handlers and constant bindings. Pass `--deep` to enable Tier 2 TypeScript Compiler API resolution for external handler files referenced via `main` / `entrypoint`. Deep cross-package dataflow through custom wrapper libraries is not yet modeled.
- **Auth guard detection (`ALC-PATH-001`, `alchesec verify`):** Detects common Cloudflare Access, GCP IAP, JWT, session, and auth middleware identifiers. When authentication is enforced in application code outside the IaC directory, declare it transparently via `authenticatedEntrypoints` in `alchesec.config.ts`, `--authenticated <ids>`, or `// alchesec-auth <ResourceId>: <reason>`.
- **Provider coverage:** v0.4.x ships 78 rules across Alchemy Core, Cloudflare, AWS, and GCP. Azure, Neon, Fly.io, and Hetzner packs are tracked in open `good first issue` tickets.

## State & Secrets Scanning

- **Encrypted envelopes:** Values wrapped in Alchemy's encrypted ciphertext envelope (`{"__sealed__": "..."}` in v2, `{"@secret": "..."}` in v1, or `ciphertext`+`iv`) are treated as encrypted and not decrypted or inspected. A v2 `{"__redacted__": ...}` value is plaintext and is reported.
- **Resource types in plans:** `alchemy plan` does not print resource types, so `analyze-plan` looks them up in your source and local `.alchemy/state/`. With a remote state store, a resource already deleted from source has no known type: `ALC-PLAN-001` is critical if its name suggests a data store (`UsersDb`), and medium otherwise.
- **Coverage notice:** Scans list resources whose type has no rules. The notice is best effort: it recognizes `Provider.Type("id", ...)` calls on imports from `alchemy/*` and `@alchemy.run/*`, not resources built by your own or third-party wrappers. A few recognized types (such as `Cloudflare.KV.Namespace`) are checked only by general rules like deletion protection.
- **Deploy-time guardrails:** `Alchesec.guard` sees resources and their props, not bindings, so attack-path and IAM rules need `alchesec scan`. Props computed from other resources are unknown until deployment.
- **`include` / `exclude`:** `--deep` still reads a handler file that a scanned resource points to, even when the file is excluded. `.gitignore` and `.alchemy/` checks always run.
- **State vs. source deletions:** A state row counts as deleted only when neither its ID nor an enclosing namespace is still quoted in the scanned source, so a deletion inside a namespace that still exists is not reported by `scan`. Pipe `alchemy plan` into `analyze-plan` for exact results.
- **Zero-leak output guarantee:** Plaintext credentials detected in `.alchemy/state/*.json` are always masked before rendering in terminal output, SARIF, PR comments, JSON, or Noru evidence bundles.

## Formal Verification (`alchesec verify` & TLA-ts)

- **Model abstraction boundary:** `alchesec verify` synthesizes finite TLA-ts state machines (`attack-path`, `iam-escalation`, and `lifecycle`) from the statically extracted Alchemy `InfraGraph`. A `PROVED` result proves that the modeled security and lifecycle invariants hold across every reachable state of that abstract model — it does **not** verify arbitrary application business logic, out-of-band cloud console/WAF rules, or runtime IAM policies defined outside Alchemy. Any declared `authenticatedEntrypoints` / `// alchesec-auth` overrides are listed explicitly in the report's assumptions, while `iam-escalation` continues to model defense-in-depth post-auth workload compromise.
- **Bounded resource scope:** To keep exhaustive state-space exploration fast, the attack-path model prioritizes the top 12 security-relevant resources (public entrypoints, bound resources, stateful stores, secret holders) and the lifecycle model bounds concurrent deployments to `deployInFlight ∈ {0, 1, 2}` and up to 10 stateful resources. Any omitted resources are reported in `truncatedResourcesCount` and `assumptions`.
- **Optional `tla` peer dependency:** `alchesec` deliberately keeps `tla` as an optional peer dependency so default `alchesec scan` installs stay fast and lightweight. `--emit-tla` works with zero extra dependencies; executing TLC requires installing `tla` (`bun add -d tla` or `npm install tla --save-dev`).
