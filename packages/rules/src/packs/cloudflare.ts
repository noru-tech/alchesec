import {
  defineRule,
  ruleDocsUrl,
  type Finding,
  type SecurityRule,
} from "@alchesec/core/rule";
import {
  buildSetPropertiesFix,
  buildRemovalPolicyFix,
  getBoolProp,
  getObjectProp,
  getStringProp,
  hasDeletionOrRetentionProtection,
  isProdContext,
} from "../helpers.ts";

const PERMISSIVE_ACCESS_RE =
  /decision\s*:\s*["']bypass["']|everyone\s*:\s*(?:true|\{\s*\})|emailDomain\s*:\s*["']\*["']|email_domain\s*:\s*\{\s*domain\s*:\s*["']\*["']\s*\}/i;

const DISABLED_IN_PROD_PATTERNS = [
  /^!\s*(?:isProd|isProduction|prod)\b/i,
  /\b(?:stage|env|environment|node_env|alchemy_stage)\s*!==?\s*["'](?:prod|production|live)["']/i,
  /\b(?:isProd|isProduction)\s*\?\s*false\s*:/i,
  /\b(?:stage|env|environment)\s*===?\s*["'](?:prod|production|live)["']\s*\?\s*false\s*:/i,
  /^(?:isDev|isDevelopment|isLocal|isPreview|isStaging)$/i,
];

function isDisabledInProdExpression(raw: string | undefined): boolean {
  if (!raw) return false;
  const trimmed = raw.trim();
  return DISABLED_IN_PROD_PATTERNS.some((re) => re.test(trimmed));
}

export const CLOUDFLARE_RULES: SecurityRule[] = [
  defineRule({
    id: "CF-WKR-001",
    title: "Production Cloudflare Worker leaves workers.dev subdomain enabled",
    description:
      "When a Worker uses custom domains/routes, leaving workers.dev enabled exposes an unprotected bypass route outside WAF/Zone rules.",
    severity: "high",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-284"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:worker") continue;
        if (!isProdContext(res, graph, config)) continue;

        const hasCustomDomain = ["domain", "domains", "routes", "customDomains"].some((key) => {
          const prop = res.properties[key];
          // Alchemy v2 detaches every custom domain on `domain: null`.
          return prop && !(prop.kind === "literal" && prop.value == null);
        });
        const workersDevConfig =
          res.properties.url ?? res.properties.workersDev ?? res.properties.workers_dev;
        // Alchemy v2 also accepts `workersDev: { enabled }`.
        const workersDevProp = workersDevConfig?.properties?.enabled ?? workersDevConfig;
        const workersDev =
          workersDevProp?.kind === "literal" && typeof workersDevProp.value === "boolean"
            ? workersDevProp.value
            : undefined;
        if (workersDev === false) continue;
        if (
          workersDevProp &&
          workersDevProp.kind !== "literal" &&
          isDisabledInProdExpression(workersDevProp.raw)
        ) {
          continue;
        }
        if (!hasCustomDomain && workersDev !== true) continue;

        findings.push({
          ruleId: "CF-WKR-001",
          title: "Production Cloudflare Worker leaves workers.dev subdomain enabled",
          severity: "high",
          provider: "cloudflare",
          resourceId: res.id,
          message: `Worker "${res.id}" leaves the public *.workers.dev route enabled in production, bypassing zone-level WAF/Access policies.`,
          remediation: "Set `workersDev: false` (Alchemy v1: `url: false`) on production Workers fronted by custom domains.",
          docsUrl: ruleDocsUrl("CF-WKR-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-284"] },
          span: res.source,
          fix: buildSetPropertiesFix(
            res,
            graph,
            "Disable workers.dev subdomain",
            res.alchemyVersion === "v2"
              ? { workersDev: workersDevConfig?.kind === "object" ? { enabled: "false" } : "false" }
              : { url: "false" },
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-WKR-002",
    title: "Cloudflare Worker missing compatibilityDate",
    description:
      "Omitting compatibilityDate causes implicit runtime behavior drift across deployments.",
    severity: "medium",
    provider: "cloudflare",
    compliance: { soc2: ["CC7.1"], iso27001: ["A.8.8"], cwe: ["CWE-1188"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:worker") continue;
        const compatObj = getObjectProp(res.properties, "compatibility");
        const compat =
          getStringProp(res.properties, "compatibilityDate", "compatibility_date") ??
          (compatObj ? getStringProp(compatObj, "date") : undefined);
        if (compat) continue;

        findings.push({
          ruleId: "CF-WKR-002",
          title: "Cloudflare Worker missing compatibilityDate",
          severity: "medium",
          provider: "cloudflare",
          resourceId: res.id,
          message: `Worker "${res.id}" does not pin a \`compatibilityDate\`.`,
          remediation: 'Pin an explicit `compatibility: { date: "2025-10-01" }` (Alchemy v1: `compatibilityDate`) to guarantee deterministic Workers runtime security behavior.',
          docsUrl: ruleDocsUrl("CF-WKR-002"),
          compliance: { soc2: ["CC7.1"], iso27001: ["A.8.8"], cwe: ["CWE-1188"] },
          span: res.source,
          fix: buildSetPropertiesFix(
            res,
            graph,
            'Pin compatibility date "2025-10-01"',
            res.alchemyVersion === "v2"
              ? { compatibility: { date: '"2025-10-01"' } }
              : { compatibilityDate: '"2025-10-01"' },
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-WKR-003",
    title: "Cloudflare Worker combines wildcard CORS with credentials/auth",
    description:
      "Setting Access-Control-Allow-Origin: * alongside credentials or Authorization headers exposes authenticated API responses cross-origin.",
    severity: "high",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.8.26"], cwe: ["CWE-942"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:worker") continue;
        if (!res.handlerSignals?.hasWildcardCors || !res.handlerSignals?.hasCorsCredentials) continue;

        findings.push({
          ruleId: "CF-WKR-003",
          title: "Cloudflare Worker combines wildcard CORS with credentials/auth",
          severity: "high",
          provider: "cloudflare",
          resourceId: res.id,
          message: `Worker "${res.id}" sets \`Access-Control-Allow-Origin: *\` alongside credentials or Authorization headers.`,
          remediation: "Restrict `Access-Control-Allow-Origin` to an explicit allowlist of trusted origins.",
          docsUrl: ruleDocsUrl("CF-WKR-003"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.8.26"], cwe: ["CWE-942"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-WKR-004",
    title: "Cloudflare Worker serving HTML without security response headers",
    description:
      "Workers returning HTML should emit baseline browser hardening headers (HSTS, X-Content-Type-Options, CSP).",
    severity: "medium",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.26"], cwe: ["CWE-693"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:worker") continue;
        if (!res.handlerSignals?.servesHtml || res.handlerSignals?.setsSecurityHeaders) continue;

        findings.push({
          ruleId: "CF-WKR-004",
          title: "Cloudflare Worker serving HTML without security response headers",
          severity: "medium",
          provider: "cloudflare",
          resourceId: res.id,
          message: `Worker "${res.id}" serves HTML responses without setting CSP, HSTS, or X-Content-Type-Options headers.`,
          remediation:
            "Add `Content-Security-Policy`, `Strict-Transport-Security`, and `X-Content-Type-Options: nosniff` headers in a response middleware.",
          docsUrl: ruleDocsUrl("CF-WKR-004"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.26"], cwe: ["CWE-693"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-R2-001",
    title: "Cloudflare R2 Bucket exposed publicly",
    description:
      "Enabling r2.dev or publicAccess on an R2 bucket exposes all stored objects on the public internet.",
    severity: "high",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:r2:bucket") continue;
        const pub = getBoolProp(res.properties, "publicAccess", "public", "allowPublicAccess", "r2Dev");
        if (pub !== true) continue;

        findings.push({
          ruleId: "CF-R2-001",
          title: "Cloudflare R2 Bucket exposed publicly",
          severity: "high",
          provider: "cloudflare",
          resourceId: res.id,
          message: `R2 Bucket "${res.id}" has public access enabled.`,
          remediation:
            "Keep R2 buckets private and serve authorized objects via signed URLs or an authenticated Worker. If intentionally public (e.g. static marketing assets), document with `// alchesec-ignore CF-R2-001: <reason>`.",
          docsUrl: ruleDocsUrl("CF-R2-001"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-R2-002",
    title: "Cloudflare R2 Bucket has overly permissive wildcard CORS policy",
    description:
      "Allowing '*' origins with mutating HTTP methods (PUT/POST/DELETE) on R2 buckets weakens browser-side isolation.",
    severity: "medium",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.8.20"], cwe: ["CWE-942"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:r2:bucket") continue;
        const corsRaw = res.properties.cors?.raw ?? res.properties.corsRules?.raw ?? "";
        if (!corsRaw) continue;
        const hasWildcardOrigin = /["']\*["']/.test(corsRaw);
        const hasMutatingMethod = /["'](?:PUT|POST|DELETE)["']/i.test(corsRaw);
        if (!hasWildcardOrigin || !hasMutatingMethod) continue;

        findings.push({
          ruleId: "CF-R2-002",
          title: "Cloudflare R2 Bucket has overly permissive wildcard CORS policy",
          severity: "medium",
          provider: "cloudflare",
          resourceId: res.id,
          message: `R2 Bucket "${res.id}" allows wildcard origin "*" with mutating HTTP methods.`,
          remediation: "Restrict R2 CORS `allowedOrigins` to your application domains.",
          docsUrl: ruleDocsUrl("CF-R2-002"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.8.20"], cwe: ["CWE-942"] },
          span: res.properties.cors?.span ?? res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-D1-001",
    title: "Production Cloudflare D1 Database missing backup or deletion protection",
    description:
      "Production D1 SQL databases should explicitly enable read replication/backup or deletion protection.",
    severity: "high",
    provider: "cloudflare",
    compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:d1:database") continue;
        if (!isProdContext(res, graph, config)) continue;
        const hasProtection =
          hasDeletionOrRetentionProtection(res) ||
          getBoolProp(res.properties, "backup", "backups", "pointInTimeRecovery") === true;
        if (hasProtection) continue;

        findings.push({
          ruleId: "CF-D1-001",
          title: "Production Cloudflare D1 Database missing backup or deletion protection",
          severity: "high",
          provider: "cloudflare",
          resourceId: res.id,
          message: `D1 Database "${res.id}" does not declare backup or deletion protection settings for production.`,
          remediation:
            res.alchemyVersion === "v2"
              ? 'Pipe `.pipe(protect())` or `.pipe(retain())` from `alchemy/RemovalPolicy` and ensure Time Travel / scheduled exports are enabled.'
              : 'Set `deletionProtection: true` (and/or `removalPolicy: "retain"`) and ensure Time Travel / scheduled exports are enabled.',
          docsUrl: ruleDocsUrl("CF-D1-001"),
          compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
          span: res.source,
          fix: buildRemovalPolicyFix(
            res,
            graph,
            "Enable deletionProtection: true",
            "deletionProtection: true",
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-KV-001",
    title: "Sensitive key written to Cloudflare KV without expiration TTL",
    description:
      "Storing sessions, tokens, or OTPs in KV without expirationTtl causes credentials to persist indefinitely.",
    severity: "medium",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-613"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        const writes = res.handlerSignals?.kvWritesWithoutTtl ?? [];
        for (const w of writes) {
          findings.push({
            ruleId: "CF-KV-001",
            title: "Sensitive key written to Cloudflare KV without expiration TTL",
            severity: "medium",
            provider: "cloudflare",
            resourceId: res.id,
            message: `Worker "${res.id}" writes sensitive KV key (${w.key}) without \`expirationTtl\` or \`expiration\`.`,
            remediation: "Always specify `{ expirationTtl: <seconds> }` when storing sessions, tokens, or secrets in KV.",
            docsUrl: ruleDocsUrl("CF-KV-001"),
            compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-613"] },
            span: w.span ?? res.source,
          });
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-ACC-001",
    title: "Cloudflare Access Policy permits everyone or wildcard email domain",
    description:
      "Zero Trust Access policies with `everyone: true` or wildcard `*` email rules defeat identity-based protection.",
    severity: "critical",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.1", "CC6.2"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType === "cloudflare:access:policy") {
          const includeRaw = res.properties.include?.raw ?? res.properties.rules?.raw ?? "";
          const allowEveryone =
            getBoolProp(res.properties, "everyone") === true ||
            PERMISSIVE_ACCESS_RE.test(includeRaw);
          if (!allowEveryone) continue;

          findings.push({
            ruleId: "CF-ACC-001",
            title: "Cloudflare Access Policy permits everyone or wildcard email domain",
            severity: "critical",
            provider: "cloudflare",
            resourceId: res.id,
            message: `Cloudflare Access Policy "${res.id}" includes \`everyone\` or a wildcard email domain.`,
            remediation: "Scope Access policies to explicit corporate email domains, IdP groups, or service tokens.",
            docsUrl: ruleDocsUrl("CF-ACC-001"),
            compliance: { soc2: ["CC6.1", "CC6.2"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
            span: res.source,
          });
        } else if (res.resourceType === "cloudflare:access:application") {
          const policiesRaw = res.properties.policies?.raw ?? "";
          if (!PERMISSIVE_ACCESS_RE.test(policiesRaw)) continue;

          findings.push({
            ruleId: "CF-ACC-001",
            title: "Cloudflare Access Policy permits everyone or wildcard email domain",
            severity: "critical",
            provider: "cloudflare",
            resourceId: res.id,
            message: `Cloudflare Access Application "${res.id}" defines an overly permissive policy (\`everyone\`, wildcard email domain, or \`bypass\`).`,
            remediation: "Scope Access policies to explicit corporate email domains, IdP groups, or service tokens.",
            docsUrl: ruleDocsUrl("CF-ACC-001"),
            compliance: { soc2: ["CC6.1", "CC6.2"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
            span: res.properties.policies?.span ?? res.source,
          });
        } else if (res.resourceType === "cloudflare:worker") {
          const accessProp = res.properties.access;
          const policiesRaw =
            accessProp?.kind === "object"
              ? accessProp.properties?.policies?.raw ?? accessProp.raw ?? ""
              : accessProp?.raw ?? "";
          if (!policiesRaw || !PERMISSIVE_ACCESS_RE.test(policiesRaw)) continue;

          findings.push({
            ruleId: "CF-ACC-001",
            title: "Cloudflare Access Policy permits everyone or wildcard email domain",
            severity: "critical",
            provider: "cloudflare",
            resourceId: res.id,
            message: `Worker "${res.id}" configures an inline Cloudflare Access policy that permits \`everyone\`, a wildcard email domain, or \`bypass\`.`,
            remediation: "Scope Worker `access.policies` to explicit corporate email domains, IdP groups, or service tokens.",
            docsUrl: ruleDocsUrl("CF-ACC-001"),
            compliance: { soc2: ["CC6.1", "CC6.2"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
            span: accessProp?.span ?? res.source,
          });
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-DNS-001",
    title: "Cloudflare DNS record disables orange-cloud proxy",
    description:
      "Setting proxied: false on HTTP-facing A/AAAA/CNAME records exposes origin IPs directly and bypasses Cloudflare WAF and DDoS mitigation.",
    severity: "medium",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-200"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:dns:record") continue;
        const recType = (getStringProp(res.properties, "type") ?? "A").toUpperCase();
        if (!["A", "AAAA", "CNAME"].includes(recType)) continue;
        if (getBoolProp(res.properties, "proxied") !== false) continue;

        const proxiedSpan = res.properties.proxied?.span;
        const fix = proxiedSpan
          ? {
              description: "Set proxied: true",
              safe: false,
              edits: [
                {
                  filePath: proxiedSpan.filePath,
                  startOffset: proxiedSpan.startOffset,
                  endOffset: proxiedSpan.endOffset,
                  replacement: "true",
                },
              ],
            }
          : undefined;

        findings.push({
          ruleId: "CF-DNS-001",
          title: "Cloudflare DNS record disables orange-cloud proxy",
          severity: "medium",
          provider: "cloudflare",
          resourceId: res.id,
          message: `DNS ${recType} record "${res.id}" sets \`proxied: false\`, exposing the origin IP past Cloudflare WAF.`,
          remediation: "Set `proxied: true` for web/API endpoints or document non-HTTP records with `// alchesec-ignore CF-DNS-001: <reason>`.",
          docsUrl: ruleDocsUrl("CF-DNS-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-200"] },
          span: res.source,
          fix,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-WAF-001",
    title: "Public auth/API Cloudflare Worker missing rate limiting or Turnstile",
    description:
      "Public Workers handling auth/login/signup routes should bind Cloudflare Rate Limiting or Turnstile to prevent credential stuffing.",
    severity: "medium",
    provider: "cloudflare",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-307"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:worker") continue;
        const looksAuthOrPublicApi = /(auth|login|signup|public|gateway)/i.test(res.id);
        if (!looksAuthOrPublicApi) continue;
        if (res.handlerSignals?.hasRateLimitOrTurnstile) continue;
        const bindingsRaw = res.properties.bindings?.raw ?? "";
        if (/rateLimit|turnstile/i.test(bindingsRaw)) continue;

        findings.push({
          ruleId: "CF-WAF-001",
          title: "Public auth/API Cloudflare Worker missing rate limiting or Turnstile",
          severity: "medium",
          provider: "cloudflare",
          resourceId: res.id,
          message: `Worker "${res.id}" appears to serve auth or public gateway traffic without Rate Limiting or Turnstile protection.`,
          remediation: "Attach a Cloudflare Rate Limiting binding or Turnstile verification to mitigate brute-force and abuse.",
          docsUrl: ruleDocsUrl("CF-WAF-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-307"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "CF-LOG-001",
    title: "Production Cloudflare Worker missing observability logging",
    description:
      "Production Workers should enable observability/logpush so security incidents can be investigated and audited.",
    severity: "low",
    provider: "cloudflare",
    compliance: { soc2: ["CC7.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "cloudflare:worker") continue;
        if (!isProdContext(res, graph, config)) continue;
        const obsObj = getObjectProp(res.properties, "observability");
        const enabled =
          getBoolProp(res.properties, "observability", "logpush") === true ||
          (obsObj ? getBoolProp(obsObj, "enabled") === true : false);
        if (enabled) continue;

        findings.push({
          ruleId: "CF-LOG-001",
          title: "Production Cloudflare Worker missing observability logging",
          severity: "low",
          provider: "cloudflare",
          resourceId: res.id,
          message: `Production Worker "${res.id}" does not enable \`observability: { enabled: true }\` or \`logpush\`.`,
          remediation: "Enable `observability: { enabled: true }` (or configure Logpush) for audit trails.",
          docsUrl: ruleDocsUrl("CF-LOG-001"),
          compliance: { soc2: ["CC7.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
          span: res.source,
          fix: buildSetPropertiesFix(res, graph, "Enable observability logging", {
            observability: { enabled: "true" },
          }),
        });
      }
      return findings;
    },
  }),
];
