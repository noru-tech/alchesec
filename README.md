# alchesec

[![npm version](https://img.shields.io/npm/v/alchesec.svg)](https://www.npmjs.com/package/alchesec)
[![CI](https://github.com/noru-tech/alchesec/actions/workflows/ci.yml/badge.svg)](https://github.com/noru-tech/alchesec/actions/workflows/ci.yml)
[![Playground](https://img.shields.io/badge/Playground-Try%20Live-a855f7.svg)](https://noru-tech.github.io/alchesec/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/noru-tech/alchesec/blob/main/LICENSE)
[![Rules](https://img.shields.io/badge/rules-78%20checks-8957e5.svg)](https://github.com/noru-tech/alchesec/blob/main/docs/rules/README.md)
[![MCP Ready](https://img.shields.io/badge/MCP-built--in-2ea043.svg)](#mcp-server-for-ai-coding-agents)

**The open-source security scanner, blast-radius analyzer, Effect policy guardrail, and MCP server for [Alchemy](https://alchemy.run) TypeScript IaC stacks.**

> **[Try the 100% Client-Side Browser Playground →](https://noru-tech.github.io/alchesec/)** — Paste any `alchemy.run.ts`, click **Auto-Harden (`--fix`)**, and inspect live SOC 2 / ISO 27001 readiness and SARIF output without installing anything.

> Traditional HCL/YAML scanners (`tfsec`, `trivy config`, `checkov`) cannot parse TypeScript Effect stacks, code-to-infra bindings, or `.alchemy/state/` snapshots. **alchesec** understands Alchemy v2 (Effect-TS) and Alchemy v1 natively — scanning 200+ resources in ~40ms via Rust-backed `oxc-parser`.

<p align="center">
  <img src="https://raw.githubusercontent.com/noru-tech/alchesec/main/docs/assets/demo.svg" alt="alchesec terminal demo showing Alchemy v2 security findings, code frames, autofix, and SOC 2 posture" width="880" />
</p>

---

## Why `alchesec`?

- **Alchemy-Native Security Moat:**
  - **Code-to-Infra Privilege Audit ([`ALC-IAM-001`](./docs/rules/alc-iam-001.md)):** Catches `ReadWriteBucketBinding` / broad bindings when your Worker or Lambda handler only invokes read operations — and auto-narrows to `ReadBucketBinding`.
  - **Public-to-Data Attack Paths ([`ALC-PATH-001`](./docs/rules/alc-path-001.md)):** Traces unauthenticated Workers, Lambda Function URLs, and Cloud Functions wired directly to D1, R2, DynamoDB, or Firestore without auth/Access guards.
  - **Secrets & `.alchemy/state/` Hygiene ([`ALC-SEC-*`](./docs/rules/alc-sec-001.md), [`ALC-STATE-*`](./docs/rules/alc-state-001.md)):** Detects hardcoded literals, unredacted `process.env.*` secrets, missing `.gitignore` entries for `.alchemy/`, and plaintext secrets leaking outside Alchemy's `{"@secret": ...}` ciphertext envelope.
  - **Blast-Radius & PR Diff Analysis (`alchesec diff` / `analyze-plan`):** Flags destructive deletes/replaces on stateful databases/buckets and PR privilege escalations.
- **[78 Built-in Rules Across 4 Packs](./docs/rules/README.md):**
  - **Alchemy Core (16)** · **Cloudflare (12)** · **AWS (12)** · **GCP (38)**
  - Every rule maps to **SOC 2 (TSC)**, **ISO/IEC 27001:2022 (Annex A)**, and **CWE**.
- **Safe AST Autofixing (`--fix`):** Byte-span edits via `oxc-parser`, syntax-verified before writing (autofix rollback & suppression invariants formally verified with [TLA-ts](./specs/autofix-engine.tla.ts)).
- **Formal Model Checking (`alchesec verify` via [TLA-ts](https://tla-ts.com)):** Compiles your Alchemy `InfraGraph` into `.tla.ts` state machines to exhaustively verify multi-hop attack-path reachability and concurrent deploy/rollback safety — emitting minimal counterexample traces when invariants fail.
- **Effect Deploy-Time Guardrails (`alchesec/policy`):** Block insecure stacks in TypeScript before `alchemy deploy` touches any cloud API.
- **Built-in MCP Server (`alchesec mcp`):** Let Claude Code, Cursor, Codex, and Antigravity harden `alchemy.run.ts` while writing code.
- **Zero Lock-In, 100% MIT:** Runs on **Bun and Node.js 20+**, zero telemetry, zero cloud credentials required for static/state scans, native **SARIF 2.1.0** for GitHub Code Scanning, and optional `--format noru` compliance evidence export.

---

## Quick Start

Works on both **Bun** (`bunx`) and **Node.js 20+** (`npx`):

```bash
# Scan your Alchemy repository in milliseconds
bunx alchesec
# or with Node.js:
npx alchesec

# Deep cross-file binding & privilege analysis + SOC 2 / ISO 27001 breakdown
bunx alchesec scan . --deep --compliance

# Preview & apply safe auto-hardening fixes
bunx alchesec scan . --fix-dry-run
bunx alchesec scan . --fix

# Check blast-radius & privilege escalation against main
bunx alchesec diff --base origin/main

# Formally verify multi-hop attack paths & deploy/rollback safety with TLA-ts (optional peer `tla`)
bunx alchesec verify . --emit-tla ./tla-models --no-exec
bun add -d tla && bunx alchesec verify .

# Pipe `alchemy plan` output for destructive change detection
alchemy plan | bunx alchesec analyze-plan
```

---

## Comparison with Traditional IaC Scanners

| Capability | `alchesec` | `tfsec` / `trivy config` | `checkov` |
| :--- | :---: | :---: | :---: |
| Alchemy v2 (Effect-TS) & v1 TypeScript AST | **Yes** | No | No |
| Code-to-Infra Binding Privilege Audit (`ReadWrite` -> `Read`) | **Yes** | No | No |
| `.alchemy/state/*.json` Secret & Encryption Hygiene | **Yes** | No | No |
| Cloudflare + AWS + GCP + Alchemy Core Rules | **Yes ([78 rules](./docs/rules/README.md))** | HCL/TF only | HCL/CFN/K8s |
| Deploy-Time TypeScript / Effect Policy Guardrails | **Yes (`alchesec/policy`)** | No | No |
| Formal TLA+ Attack-Path & Rollback Verification | **Yes (`alchesec verify`)** | No | No |
| Built-in MCP Server for AI Coding Agents | **Yes (`alchesec mcp`)** | No | No |
| SARIF 2.1.0 + SOC 2 / ISO 27001 Control Mapping | **Yes** | Partial | Yes |

---

## GitHub Action (PR Comments + GitHub Code Scanning)

```yaml
name: Alchemy Security
on: [pull_request]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  alchesec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: noru-tech/alchesec@v1
        with:
          deep: true
          preset: soc2
          fail-on: high
          comment-pr: true
          upload-sarif: true
```

---

## MCP Server for AI Coding Agents

Prevent AI coding assistants from introducing public buckets, plaintext secrets, or over-privileged bindings:

```json
{
  "mcpServers": {
    "alchesec": {
      "command": "npx",
      "args": ["-y", "alchesec", "mcp"]
    }
  }
}
```

Tools exposed: `scan_alchemy_project`, `analyze_alchemy_snippet`, `verify_alchemy_stack`, `explain_rule`, `suggest_hardening_fix`, and `check_compliance_posture`.

---

## Deploy-Time Effect Policy Guardrails (`alchesec/policy`)

```bash
bun add -d alchesec
# or: npm install alchesec --save-dev
```

```ts
import { Alchesec, definePolicy, presets } from "alchesec/policy";

const requireOwnerTag = definePolicy({
  id: "ORG-TAG-001",
  severity: "high",
  title: "Production resources require an owner tag",
  check: (resource, ctx) =>
    ctx.stage === "prod" && !resource.properties.tags
      ? { message: `Resource "${resource.id}" is missing tags.owner` }
      : undefined,
});

// alchemy.run.ts: call it last, once every resource is declared
export default Alchemy.Stack("app", { providers, state }, Effect.gen(function* () {
  yield* Cloudflare.R2.Bucket("Assets", {});

  Alchesec.guard(yield* Stack, { // import { Stack } from "alchemy/Stack"
    presets: [presets.soc2],
    customPolicies: [requireOwnerTag],
    failOn: "high",
  });
}));
```

A violation throws before `alchemy plan` or `alchemy deploy` contacts a cloud API. The stage is taken from the stack. You can also pass a plain manifest: `{ resources: [{ id, provider, resourceType, properties }] }`.

---

## Inline Suppressions & App-Layer Auth Declarations (Auditor-Friendly)

Suppress an intentional exception with a mandatory audit rationale:

```ts
// alchesec-ignore CF-R2-001: Public marketing brand assets bucket
export const BrandAssets = Cloudflare.R2.Bucket("BrandAssets", {
  publicAccess: true,
});
```

When a public entrypoint enforces authentication in application code outside the IaC directory (e.g. Clerk, Auth0, JWT/session middleware, or API keys), declare it with an audit reason via an inline comment (`// alchesec-auth: <reason>` or `// alchesec-auth ServiceApi, ServiceApp: <reason>`), `--authenticated ServiceApi,ServiceApp`, or `alchesec.config.ts`:

```ts
export default {
  authenticatedEntrypoints: [
    { resourceId: "ServiceApi", reason: "Clerk JWT + API key auth in apps/api" },
    { resourceId: "ServiceApp", reason: "Clerk session middleware in apps/app" },
  ],
};
```

Declared entrypoints are surfaced in `alchesec verify` assumptions, unguarded sibling services remain checked by `attack-path`, and `iam-escalation` retains defense-in-depth post-auth workload compromise verification.

---

## Rule Catalog & Compliance Matrices

Browse all 78 rules, SOC 2 Trust Services Criteria mappings, and ISO/IEC 27001:2022 Annex A coverage in **[docs/rules/README.md](./docs/rules/README.md)**, or inspect any rule from your terminal:

```bash
bunx alchesec rules
bunx alchesec rules ALC-IAM-001
```

---

## Contributing a Rule in 15 Minutes

```bash
bun install
bun run new-rule cloudflare CF-QUE-001 "Queue missing dead-letter queue"
bun run docs:generate
bun test
```

See [CONTRIBUTING.md](./CONTRIBUTING.md), [KNOWN-LIMITATIONS.md](./KNOWN-LIMITATIONS.md), [CHANGELOG.md](./CHANGELOG.md), and [llms.txt](./llms.txt).

---

## License & Stewardship

MIT License — see [LICENSE](./LICENSE).

Built and maintained by **[Noru](https://noru.tech)** — continuous compliance automation for modern engineering teams. Export `--format noru` to map your Alchemy security posture directly to SOC 2 & ISO 27001 evidence.
