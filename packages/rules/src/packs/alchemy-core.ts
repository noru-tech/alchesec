import {
  createSpan,
  defineRule,
  ruleDocsUrl,
  type Finding,
  type SecurityRule,
} from "@alchesec/core/browser";
import {
  buildInsertPropertyFix,
  buildRemovalPolicyFix,
  getBoolProp,
  getStringProp,
  hasDeletionOrRetentionProtection,
  isProdContext,
  walkProperties,
} from "../helpers.ts";

const SECRET_KEY_RE =
  /(secret|password|passwd|api[_-]?key|token|private[_-]?key|access[_-]?key|auth[_-]?token|webhook[_-]?secret|jwt|signing[_-]?key|database[_-]?url|db[_-]?url)/i;

const OIDC_CLAIM_KEY_RE =
  /(?:^|\.)(?:token\.actions\.githubusercontent\.com|accounts\.google\.com|oidc\.eks\.|cognito-identity\.amazonaws\.com)(?::[a-z_]+)?$/i;

const LITERAL_SECRET_VALUE_RE =
  /^(?:AKIA[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{16,}|gh[pous]_[A-Za-z0-9_]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|-----BEGIN .*PRIVATE KEY-----|postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@)/;

const FALLBACK_SECRET_RE =
  /(?:(?:process\.env|Bun\.env|env)\.([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|SIGNING_KEY|WEBHOOK_SECRET|DATABASE_URL|AUTH_KEY))\s*(?:\?\?|\|\|)\s*["'`]([^"'`\n]{6,})["'`]|Config\.(?:redacted|Redacted|string|String)\s*\(\s*["']([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|SIGNING_KEY|WEBHOOK_SECRET|DATABASE_URL|AUTH_KEY))["']\s*\)\.pipe\s*\([^)]{0,120}withDefault\s*\(\s*["'`]([^"'`\n]{6,})["'`])/g;

const NON_SECRET_SUFFIX_RE = /(?:_KID|_KEY_ID|_PUBLIC_KEY|_HEADER|_NAME|_LABEL|_URL_BASE)$/i;
const SECRET_IDENTIFIER_KEY_RE = /^(?:secretId|secretName|secretRef|secretKeyRef|secretPath|secretArn)$/i;

const DISABLED_TLS_RE = /\brejectUnauthorized\s*:\s*false\b|\bsslmode\s*=\s*disable\b/gi;

const LOCAL_OR_INTERNAL_HTTP_RE =
  /^http:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|[^/\s]+\.(?:local|internal|invalid|localhost|test|example)(?:[:/]|$)|example\.com(?:[:/]|$))/i;

const READ_ONLY_OPS = new Set([
  "get",
  "head",
  "list",
  "select",
  "query",
  "read",
  "fetch",
  "exists",
  "getObject",
  "getItem",
  "scan",
]);

const WRITE_OPS = new Set([
  "put",
  "set",
  "delete",
  "del",
  "remove",
  "update",
  "insert",
  "write",
  "create",
  "exec",
  "run",
  "putObject",
  "deleteObject",
  "putItem",
  "deleteItem",
  "updateItem",
  "batchWrite",
]);

export const ALCHEMY_CORE_RULES: SecurityRule[] = [
  defineRule({
    id: "ALC-SEC-001",
    title: "Hardcoded secret literal passed to Alchemy resource",
    description:
      "Detects plaintext credentials or secret literals passed directly to resource properties without Redacted / alchemy.secret().",
    severity: "critical",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.1"],
      iso27001: ["A.8.24"],
      cwe: ["CWE-798"],
    },
    vulnerableExample: `Cloudflare.Worker("Api", { env: { STRIPE_SECRET: "sk_live_51Abc..." } })`,
    hardenedExample: `Cloudflare.Worker("Api", { env: { STRIPE_SECRET: Config.redacted("STRIPE_SECRET") } })`,
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        walkProperties(res.properties, (key, val) => {
          if (val.kind !== "literal" || typeof val.value !== "string") return;
          const str = val.value.trim();
          if (str.length < 8) return;
          const isPublicAccessKeyId =
            /(?:access[_-]?key[_-]?id|awsaccesskeyid)$/i.test(key) &&
            /^AKIA[0-9A-Z]{16}$/.test(str);
          if (isPublicAccessKeyId || SECRET_IDENTIFIER_KEY_RE.test(key)) return;
          const matchesValue = LITERAL_SECRET_VALUE_RE.test(str);
          const matchesKey =
            SECRET_KEY_RE.test(key) &&
            !OIDC_CLAIM_KEY_RE.test(key) &&
            !/^(example|placeholder|changeme|test|dummy|none)$/i.test(str);
          if (!matchesValue && !matchesKey) return;

          findings.push({
            ruleId: "ALC-SEC-001",
            title: "Hardcoded secret literal passed to Alchemy resource",
            severity: "critical",
            provider: "alchemy",
            resourceId: res.id,
            message: `Resource "${res.id}" passes a hardcoded secret literal for "${key}". Plaintext secrets leak into git history and unencrypted Alchemy state.`,
            remediation:
              'Wrap secrets with `Config.redacted("VAR_NAME")` (Alchemy v2) or `alchemy.secret(process.env.VAR_NAME)` (Alchemy v1).',
            docsUrl: ruleDocsUrl("ALC-SEC-001"),
            compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-798"] },
            span: val.span ?? res.source,
          });
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-SEC-002",
    title: "Sensitive process.env secret passed unredacted",
    description:
      "Passing process.env.* secrets directly into Alchemy resource config writes the resolved value in plaintext to .alchemy/state.",
    severity: "high",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.1"],
      iso27001: ["A.8.24"],
      cwe: ["CWE-312"],
    },
    vulnerableExample: `Worker("api", { bindings: { API_SECRET: process.env.API_SECRET } })`,
    hardenedExample: `Worker("api", { bindings: { API_SECRET: alchemy.secret(process.env.API_SECRET) } })`,
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        walkProperties(res.properties, (key, val) => {
          if (val.kind !== "env" || val.isRedacted) return;
          const envName = val.envVarName ?? key;
          if (!SECRET_KEY_RE.test(key) && !SECRET_KEY_RE.test(envName)) return;

          const fix =
            val.span && val.raw
              ? {
                  description:
                    res.alchemyVersion === "v2"
                      ? `Wrap ${val.raw} with Redacted.make(...)`
                      : `Wrap ${val.raw} with alchemy.secret(...)`,
                  safe: false,
                  edits: [
                    {
                      filePath: val.span.filePath,
                      startOffset: val.span.startOffset,
                      endOffset: val.span.endOffset,
                      replacement:
                        res.alchemyVersion === "v2"
                          ? `Config.redacted("${envName}")`
                          : `alchemy.secret(${val.raw})`,
                    },
                  ],
                }
              : undefined;

          findings.push({
            ruleId: "ALC-SEC-002",
            title: "Sensitive process.env secret passed unredacted",
            severity: "high",
            provider: "alchemy",
            resourceId: res.id,
            message: `Resource "${res.id}" passes "${val.raw ?? envName}" unredacted into "${key}", which can persist raw credentials into state files.`,
            remediation:
              res.alchemyVersion === "v2"
                ? `Use \`Config.redacted("${envName}")\` or \`Redacted.make(...)\` so Alchemy encrypts the value in state.`
                : `Wrap with \`alchemy.secret(${val.raw ?? `process.env.${envName}`})\` so Alchemy encrypts the value in state.`,
            docsUrl: ruleDocsUrl("ALC-SEC-002"),
            compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-312"] },
            span: val.span ?? res.source,
            fix,
          });
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-STATE-001",
    title: ".alchemy state directory is not gitignored or is tracked in git",
    description:
      "Alchemy local state files under .alchemy/ contain infrastructure metadata and potentially secrets; committing them to git exposes your cloud posture.",
    severity: "critical",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      iso27001: ["A.8.11"],
      cwe: ["CWE-538"],
    },
    evaluate(graph) {
      const ctx = graph.stateContext;
      if (!ctx.alchemyDirExists && ctx.trackedStateFiles.length === 0) return [];
      if (ctx.alchemyDirGitIgnored && ctx.trackedStateFiles.length === 0) return [];

      const gitignorePath = ctx.gitignorePath;
      const gitignoreContent = gitignorePath ? graph.fileContents[gitignorePath] : undefined;
      const fix =
        gitignorePath && gitignoreContent !== undefined && !ctx.alchemyDirGitIgnored
          ? {
              description: "Add .alchemy/ to .gitignore",
              safe: true,
              edits: [
                {
                  filePath: gitignorePath,
                  startOffset: gitignoreContent.length,
                  endOffset: gitignoreContent.length,
                  replacement: `${gitignoreContent.endsWith("\n") || gitignoreContent.length === 0 ? "" : "\n"}.alchemy/\n`,
                },
              ],
            }
          : undefined;

      const reason =
        ctx.trackedStateFiles.length > 0
          ? `${ctx.trackedStateFiles.length} state file(s) under .alchemy/ are tracked in git (${ctx.trackedStateFiles.slice(0, 3).join(", ")}).`
          : `.alchemy/ directory exists but is not listed in .gitignore.`;

      return [
        {
          ruleId: "ALC-STATE-001",
          title: ".alchemy state directory is not gitignored or is tracked in git",
          severity: "critical",
          provider: "alchemy",
          message: reason,
          remediation:
            "Add `.alchemy/` to `.gitignore`, untrack existing files with `git rm -r --cached .alchemy`, and rotate any exposed credentials.",
          docsUrl: ruleDocsUrl("ALC-STATE-001"),
          compliance: { soc2: ["CC6.1", "CC6.7"], iso27001: ["A.8.11"], cwe: ["CWE-538"] },
          fix,
        },
      ];
    },
  }),

  defineRule({
    id: "ALC-STATE-002",
    title: "Unencrypted secret detected in .alchemy state file",
    description:
      "Scans .alchemy/state/*.json for sensitive values stored outside Alchemy's encrypted secret envelope, including `Redacted` values, which Alchemy v2 writes in plaintext unless StateEncryption is configured.",
    severity: "critical",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.1"],
      iso27001: ["A.8.24"],
      cwe: ["CWE-312"],
    },
    evaluate(graph) {
      return graph.stateContext.unencryptedSecrets.map((sec) => ({
        ruleId: "ALC-STATE-002",
        title: "Unencrypted secret detected in .alchemy state file",
        severity: "critical",
        provider: "alchemy",
        resourceId: sec.resourceId,
        message: `${sec.reason} at "${sec.keyPath}" in ${sec.stateFile} (preview: ${sec.maskedPreview}).`,
        remediation:
          "Provide a `StateEncryption` to the state store (Alchemy v1: wrap the value in `alchemy.secret()`), re-deploy to re-encrypt state, and rotate the exposed credential. `Redacted` alone hides values from logs, not from state.",
        docsUrl: ruleDocsUrl("ALC-STATE-002"),
        compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-312"] },
      }));
    },
  }),

  defineRule({
    id: "ALC-STATE-003",
    title: "Local state store configured for production stage",
    description:
      "Using Alchemy.localState() or FileSystemStateStore in production prevents safe team locking, backup, and auditability.",
    severity: "high",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.1", "A1.2"],
      iso27001: ["A.8.13"],
      cwe: ["CWE-668"],
    },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const stack of graph.stacks) {
        const stage = (config.stage ?? stack.stage ?? "").toLowerCase();
        const isProd = stage === "prod" || stage === "production" || stage === "live";
        if (stack.stateBackend === "local" && isProd) {
          findings.push({
            ruleId: "ALC-STATE-003",
            title: "Local state store configured for production stage",
            severity: "high",
            provider: "alchemy",
            resourceId: stack.name,
            message: `Stack "${stack.name}" uses local state in production stage ("${stage}").`,
            remediation:
              "Use an encrypted remote state store (e.g., `Cloudflare.state()` or `AWS.state()` backed by S3/R2) for production stages.",
            docsUrl: ruleDocsUrl("ALC-STATE-003"),
            compliance: { soc2: ["CC6.1", "A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-668"] },
            span: stack.source,
          });
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-STATE-004",
    title: "Stack handles secrets without StateEncryption configured",
    description:
      "Stacks declaring secrets should configure Alchemy StateEncryption, a state password, or an encrypted remote state store (such as Cloudflare.state()) so state snapshots remain encrypted at rest.",
    severity: "high",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.1"],
      iso27001: ["A.8.24"],
      cwe: ["CWE-311"],
    },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const stack of graph.stacks) {
        if (stack.usesSecrets && !stack.hasStateEncryption) {
          findings.push({
            ruleId: "ALC-STATE-004",
            title: "Stack handles secrets without StateEncryption configured",
            severity: "high",
            provider: "alchemy",
            resourceId: stack.name,
            message: `Stack "${stack.name}" references secrets but does not configure a StateEncryption layer, encrypted remote state store, or password.`,
            remediation:
              "Provide Alchemy's `StateEncryption` layer or an encrypted remote state store such as `Cloudflare.state()` (v2), or set `password` from a KMS/CI secret (v1) so state secrets are encrypted at rest.",
            docsUrl: ruleDocsUrl("ALC-STATE-004"),
            compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-311"] },
            span: stack.source,
          });
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-RES-001",
    title: "Stateful resource missing deletion protection (RemovalPolicy.Retain)",
    description:
      "Databases and object storage buckets in production should explicitly retain data on stack teardown to prevent accidental data loss.",
    severity: "high",
    provider: "alchemy",
    compliance: {
      soc2: ["A1.2"],
      iso27001: ["A.8.13"],
      cwe: ["CWE-404"],
    },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (!res.isStateful) continue;
        if (!isProdContext(res, graph, config)) continue;

        if (hasDeletionOrRetentionProtection(res)) continue;
        const forceDestroy = getBoolProp(res.properties, "forceDestroy");

        findings.push({
          ruleId: "ALC-RES-001",
          title: "Stateful resource missing deletion protection (RemovalPolicy.Retain)",
          severity: "high",
          provider: "alchemy",
          resourceId: res.id,
          message:
            forceDestroy === true
              ? `Stateful resource "${res.id}" (${res.resourceType}) sets \`forceDestroy: true\`, permitting destructive teardown of non-empty data in production.`
              : `Stateful resource "${res.id}" (${res.resourceType}) has no deletion protection or RemovalPolicy.Retain configured.`,
          remediation:
            res.alchemyVersion === "v2"
              ? 'Pipe `.pipe(protect())` or `.pipe(retain())` from `alchemy/RemovalPolicy` so refactors or teardown runs cannot silently destroy production data.'
              : 'Add `removalPolicy: "retain"` (or `deletionProtection: true`) so refactors or teardown runs cannot silently destroy production data.',
          docsUrl: ruleDocsUrl("ALC-RES-001"),
          compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
          span: res.source,
          fix: buildRemovalPolicyFix(
            res,
            graph,
            'Add removalPolicy: "retain"',
            'removalPolicy: "retain"',
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-IAM-001",
    title: "Over-privileged Alchemy Effect binding (write granted, read-only used)",
    description:
      "Detects when a Worker or Function binds a datastore with ReadWrite/Admin privileges while handler code only executes read operations.",
    severity: "high",
    provider: "alchemy",
    requiresDeep: true,
    compliance: {
      soc2: ["CC6.3"],
      iso27001: ["A.8.2"],
      cwe: ["CWE-250"],
    },
    evaluate(graph) {
      const findings: Finding[] = [];
      const resourceById = new Map(graph.resources.map((r) => [r.id, r]));
      for (const edge of graph.bindings) {
        const srcRes = resourceById.get(edge.fromResourceId);
        // Alchemy v1 Cloudflare Worker `bindings: { BUCKET }` has no read-only R2 binding type
        if (srcRes?.alchemyVersion === "v1" && srcRes.provider === "cloudflare") {
          continue;
        }
        if (edge.grantedPrivilege !== "read-write" && edge.grantedPrivilege !== "admin") {
          continue;
        }
        const ops = edge.observedOperations ?? [];
        if (ops.length === 0) continue;

        const hasRead = ops.some((o) => READ_ONLY_OPS.has(o));
        const hasWrite = ops.some((o) => WRITE_OPS.has(o));
        if (!hasRead || hasWrite) continue;

        let fix;
        if (edge.source && edge.bindingSymbol && /ReadWrite/i.test(edge.bindingSymbol)) {
          const src = graph.fileContents[edge.source.filePath];
          const snippet = src?.slice(edge.source.startOffset, edge.source.endOffset);
          if (snippet && /ReadWrite/.test(snippet)) {
            fix = {
              description: "Narrow ReadWrite binding to ReadOnly",
              safe: true,
              edits: [
                {
                  filePath: edge.source.filePath,
                  startOffset: edge.source.startOffset,
                  endOffset: edge.source.endOffset,
                  replacement: snippet.replace(/ReadWrite/g, "ReadOnly"),
                },
              ],
            };
          }
        }

        findings.push({
          ruleId: "ALC-IAM-001",
          title: "Over-privileged Alchemy Effect binding (write granted, read-only used)",
          severity: "high",
          provider: "alchemy",
          resourceId: edge.fromResourceId,
          message: `"${edge.fromResourceId}" grants "${edge.grantedPrivilege}" access to "${edge.toResourceId}" (${edge.bindingSymbol ?? "binding"}), but only invokes read operations (${ops.join(", ")}).`,
          remediation:
            "Replace the ReadWrite/Admin binding with its ReadOnly equivalent to enforce compile-time least privilege.",
          docsUrl: ruleDocsUrl("ALC-IAM-001"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
          span: edge.source,
          fix,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-PATH-001",
    title: "Unauthenticated public entrypoint bound directly to stateful datastore",
    description:
      "Flags public HTTP Workers, Lambda Function URLs, or Cloud Functions wired directly to a database/bucket without a detected auth or Cloudflare Access guard.",
    severity: "high",
    provider: "alchemy",
    requiresDeep: true,
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      iso27001: ["A.8.20"],
      cwe: ["CWE-306"],
    },
    evaluate(graph) {
      const findings: Finding[] = [];
      const resourceById = new Map(graph.resources.map((r) => [r.id, r]));

      for (const edge of graph.bindings) {
        const src = resourceById.get(edge.fromResourceId);
        const target = resourceById.get(edge.toResourceId);
        if (!src || !target) continue;
        if (!src.isPublicEntrypoint || !target.isStateful) continue;

        const explicitlyPrivate =
          getStringProp(src.properties, "authType") === "AWS_IAM" ||
          getBoolProp(src.properties, "allowUnauthenticated") === false;
        if (explicitlyPrivate) continue;
        if (edge.hasAuthGuard || src.handlerSignals?.hasAuthGuard) continue;

        findings.push({
          ruleId: "ALC-PATH-001",
          title: "Unauthenticated public entrypoint bound directly to stateful datastore",
          severity: "high",
          provider: "alchemy",
          resourceId: src.id,
          message: `Public attack path detected: "${src.id}" (${src.resourceType}) -> "${target.id}" (${target.resourceType}) with ${edge.grantedPrivilege} access and no detected auth/Access guard.`,
          remediation:
            "Add authentication middleware (Cloudflare Access, JWT/session verification, or IAM authorizer) before accessing stateful storage, or document an intentional public endpoint with `// alchesec-ignore ALC-PATH-001: <reason>`.",
          docsUrl: ruleDocsUrl("ALC-PATH-001"),
          compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-306"] },
          span: edge.source ?? src.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-PLAN-001",
    title: "Destructive plan change on stateful resource",
    description:
      "Flags plan or state diffs that delete or replace a stateful database or storage bucket. Resources whose type cannot be determined are reported at medium severity.",
    severity: "critical",
    provider: "alchemy",
    compliance: {
      soc2: ["CC8.1", "A1.2"],
      iso27001: ["A.8.32"],
      cwe: ["CWE-404"],
    },
    evaluate(graph) {
      const diff = graph.planDiff;
      if (!diff) return [];
      return diff.changes
        .filter(
          (c) =>
            (c.isStateful || c.typeUnresolved) && (c.action === "delete" || c.action === "replace"),
        )
        .map((c) => ({
          ruleId: "ALC-PLAN-001",
          title: "Destructive plan change on stateful resource",
          // Without a type we cannot tell a database from a Worker: surface it below the default gate.
          severity: c.isStateful ? "critical" : "medium",
          provider: "alchemy",
          resourceId: c.resourceId,
          message: c.isStateful
            ? `Plan (${diff.source}) schedules destructive "${c.action}" on stateful resource "${c.resourceId}" (${c.resourceType}).`
            : `Plan (${diff.source}) schedules "${c.action}" on "${c.resourceId}", whose type is not in source or local state. Confirm it holds no data.`,
          remediation:
            "Verify a backup snapshot exists, confirm `RemovalPolicy.Retain` is set if data must survive, and require senior review before deploying.",
          docsUrl: ruleDocsUrl("ALC-PLAN-001"),
          compliance: { soc2: ["CC8.1", "A1.2"], iso27001: ["A.8.32"], cwe: ["CWE-404"] },
        }));
    },
  }),

  defineRule({
    id: "ALC-PLAN-002",
    title: "PR diff introduces binding privilege escalation",
    description:
      "Flags diffs that add write/admin resource bindings or escalate existing binding permissions.",
    severity: "high",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.3", "CC8.1"],
      iso27001: ["A.8.32"],
      cwe: ["CWE-269"],
    },
    evaluate(graph) {
      const diff = graph.planDiff;
      if (!diff) return [];
      return diff.privilegeEscalations.map((esc) => ({
        ruleId: "ALC-PLAN-002",
        title: "PR diff introduces binding privilege escalation",
        severity: "high",
        provider: "alchemy",
        resourceId: esc.fromResourceId,
        message: `${esc.fromResourceId} -> ${esc.toResourceId}: ${esc.reason}.`,
        remediation:
          "Review whether elevated privileges are strictly required and ensure security approval is recorded on the PR.",
        docsUrl: ruleDocsUrl("ALC-PLAN-002"),
        compliance: { soc2: ["CC6.3", "CC8.1"], iso27001: ["A.8.32"], cwe: ["CWE-269"] },
      }));
    },
  }),

  defineRule({
    id: "ALC-SUPPLY-001",
    title: "Container resource uses unpinned or :latest image tag",
    description:
      "Mutable image tags (:latest or untagged) break reproducible deployments and allow unreviewed upstream image changes.",
    severity: "medium",
    provider: "alchemy",
    compliance: {
      soc2: ["CC7.1"],
      iso27001: ["A.8.8"],
      cwe: ["CWE-829"],
    },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        const images: Array<{ image: string; span?: Finding["span"] }> = [];
        const directImage = getStringProp(res.properties, "image", "baseImage", "from");
        if (directImage) {
          images.push({ image: directImage, span: res.properties.image?.span ?? res.source });
        }
        // Inspect Cloud Run v2 `template.containers[].image`
        const tpl = res.properties.template;
        const containers =
          tpl?.kind === "object" && tpl.properties?.containers?.kind === "array"
            ? tpl.properties.containers.items ?? []
            : [];
        for (const c of containers) {
          if (c.kind === "object" && c.properties) {
            const img = getStringProp(c.properties, "image");
            if (img) {
              images.push({ image: img, span: c.properties.image?.span ?? res.source });
            }
          }
        }

        for (const { image, span } of images) {
          const isDigestPinned = /@sha256:[a-f0-9]{64}$/i.test(image);
          const hasFloatingTag = image.endsWith(":latest") || !image.includes(":");
          if (isDigestPinned || !hasFloatingTag) continue;

          findings.push({
            ruleId: "ALC-SUPPLY-001",
            title: "Container resource uses unpinned or :latest image tag",
            severity: "medium",
            provider: "alchemy",
            resourceId: res.id,
            message: `Resource "${res.id}" references mutable container image "${image}".`,
            remediation:
              "Pin the image to an explicit version tag and immutable SHA-256 digest (e.g., `nginx:1.27@sha256:...`).",
            docsUrl: ruleDocsUrl("ALC-SUPPLY-001"),
            compliance: { soc2: ["CC7.1"], iso27001: ["A.8.8"], cwe: ["CWE-829"] },
            span,
          });
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-SEC-003",
    title: "Hardcoded fallback secret in env or Config.withDefault()",
    description:
      "Providing a hardcoded string fallback for a secret, token, or state encryption password via `??`, `||`, or `Config.withDefault()` silently weakens production security when the env var is omitted.",
    severity: "high",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.1"],
      iso27001: ["A.8.24"],
      cwe: ["CWE-798"],
    },
    vulnerableExample: `password: process.env.ALCHEMY_PASSWORD ?? "super-secret-fallback"`,
    hardenedExample: `password: Config.redacted("ALCHEMY_PASSWORD")`,
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const [filePath, source] of Object.entries(graph.fileContents)) {
        if (!/\.(ts|tsx|mts|js|mjs)$/.test(filePath)) continue;
        FALLBACK_SECRET_RE.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = FALLBACK_SECRET_RE.exec(source)) !== null) {
          const varName = match[1] ?? match[3] ?? "";
          const fallbackVal = match[2] ?? match[4] ?? "";
          if (!varName || NON_SECRET_SUFFIX_RE.test(varName)) continue;
          if (/^(?:example|placeholder|changeme|dummy|replace-me)$/i.test(fallbackVal.trim())) {
            continue;
          }
          findings.push({
            ruleId: "ALC-SEC-003",
            title: "Hardcoded fallback secret in env or Config.withDefault()",
            severity: "high",
            provider: "alchemy",
            message: `Secret "${varName}" falls back to a hardcoded string literal in source. If the environment variable is unset in CI or production, the hardcoded credential is silently used.`,
            remediation:
              "Fail fast when required secrets are missing instead of falling back to a literal string in git (or gate local dev defaults strictly behind an explicit dev-only check).",
            docsUrl: ruleDocsUrl("ALC-SEC-003"),
            compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-798"] },
            span: createSpan(filePath, source, match.index, match.index + match[0].length),
          });
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-SEC-004",
    title: "Plaintext HTTP external endpoint configured in production resource",
    description:
      "Using unencrypted http:// URLs for external endpoints or webhooks exposes credentials and payloads in transit.",
    severity: "medium",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.7"],
      iso27001: ["A.8.24"],
      cwe: ["CWE-319"],
    },
    vulnerableExample: `Cloudflare.Worker("Api", { env: { WEBHOOK_URL: "http://hooks.partner.io/events" } })`,
    hardenedExample: `Cloudflare.Worker("Api", { env: { WEBHOOK_URL: "https://hooks.partner.io/events" } })`,
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (!isProdContext(res, graph, config)) continue;
        walkProperties(res.properties, (key, val) => {
          if (val.kind !== "literal" || typeof val.value !== "string") return;
          const str = val.value.trim();
          if (!str.startsWith("http://")) return;
          if (LOCAL_OR_INTERNAL_HTTP_RE.test(str)) return;
          findings.push({
            ruleId: "ALC-SEC-004",
            title: "Plaintext HTTP external endpoint configured in production resource",
            severity: "medium",
            provider: "alchemy",
            resourceId: res.id,
            message: `Resource "${res.id}" configures an unencrypted external HTTP URL for "${key}" (${str.slice(0, 60)}).`,
            remediation: "Use `https://` to enforce TLS encryption in transit.",
            docsUrl: ruleDocsUrl("ALC-SEC-004"),
            compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-319"] },
            span: val.span ?? res.source,
          });
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "ALC-STATE-005",
    title: "Alchemy repository .gitignore does not exclude .alchemy/ state directory",
    description:
      "Even before local state files exist, .gitignore should exclude .alchemy/ so developers cannot accidentally commit infrastructure state or encrypted keys on their first deploy.",
    severity: "medium",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      iso27001: ["A.8.11"],
      cwe: ["CWE-538"],
    },
    evaluate(graph) {
      const ctx = graph.stateContext;
      // Only fire proactively when .gitignore exists, Alchemy resources/stacks were found, and ALC-STATE-001 hasn't already fired
      if (!ctx.gitignorePath || ctx.alchemyDirGitIgnored || ctx.alchemyDirExists || ctx.trackedStateFiles.length > 0) {
        return [];
      }
      if (graph.resources.length === 0 && graph.stacks.length === 0) return [];

      const gitignoreContent = graph.fileContents[ctx.gitignorePath];
      const fix =
        gitignoreContent !== undefined
          ? {
              description: "Add .alchemy/ to .gitignore",
              safe: true,
              edits: [
                {
                  filePath: ctx.gitignorePath,
                  startOffset: gitignoreContent.length,
                  endOffset: gitignoreContent.length,
                  replacement: `${gitignoreContent.endsWith("\n") || gitignoreContent.length === 0 ? "" : "\n"}.alchemy/\n`,
                },
              ],
            }
          : undefined;

      return [
        {
          ruleId: "ALC-STATE-005",
          title: "Alchemy repository .gitignore does not exclude .alchemy/ state directory",
          severity: "medium",
          provider: "alchemy",
          message:
            "This repository defines Alchemy infrastructure, but `.gitignore` does not ignore `.alchemy/`. Local deploys can accidentally stage state snapshots into git.",
          remediation: "Add `.alchemy/` to `.gitignore`.",
          docsUrl: ruleDocsUrl("ALC-STATE-005"),
          compliance: { soc2: ["CC6.1", "CC6.7"], iso27001: ["A.8.11"], cwe: ["CWE-538"] },
          fix,
        },
      ];
    },
  }),

  defineRule({
    id: "ALC-TLS-001",
    title: "TLS certificate verification disabled (rejectUnauthorized: false or sslmode=disable)",
    description:
      "Disabling TLS certificate validation or database SSL exposes Alchemy stacks and database migrations to man-in-the-middle interception.",
    severity: "critical",
    provider: "alchemy",
    compliance: {
      soc2: ["CC6.7"],
      iso27001: ["A.8.24"],
      cwe: ["CWE-295"],
    },
    vulnerableExample: `ssl: { rejectUnauthorized: false }`,
    hardenedExample: `ssl: { rejectUnauthorized: true }`,
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const [filePath, source] of Object.entries(graph.fileContents)) {
        if (!/\.(ts|tsx|mts|js|mjs)$/.test(filePath)) continue;
        DISABLED_TLS_RE.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = DISABLED_TLS_RE.exec(source)) !== null) {
          findings.push({
            ruleId: "ALC-TLS-001",
            title: "TLS certificate verification disabled (rejectUnauthorized: false or sslmode=disable)",
            severity: "critical",
            provider: "alchemy",
            message: `Found "${match[0]}", which disables TLS certificate validation or transport encryption.`,
            remediation:
              "Remove `rejectUnauthorized: false` / `sslmode=disable` and verify certificates using trusted CA bundles (`sslmode=verify-full`).",
            docsUrl: ruleDocsUrl("ALC-TLS-001"),
            compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-295"] },
            span: createSpan(filePath, source, match.index, match.index + match[0].length),
          });
        }
      }
      return findings;
    },
  }),
];
