import {
  defineRule,
  ruleDocsUrl,
  type Finding,
  type PropertyValue,
  type ResourceNode,
  type SecurityRule,
} from "@alchesec/core/browser";
import {
  getBoolProp,
  getNumberProp,
  getObjectProp,
  getStringProp,
  isProdContext,
} from "../helpers.ts";

const DANGEROUS_RUNTIME_PROJECT_ROLES = new Set([
  "roles/secretmanager.secretaccessor",
  "roles/secretmanager.admin",
  "roles/iam.serviceaccounttokencreator",
  "roles/iam.workloadidentityuser",
  "roles/iam.serviceaccountadmin",
  "roles/iam.serviceaccountkeyadmin",
  "roles/iam.securityadmin",
  "roles/resourcemanager.projectiamadmin",
  "roles/compute.loadbalanceradmin",
  "roles/run.developer",
  "roles/run.admin",
]);

const DANGEROUS_READER_PERMISSIONS = [
  "secretmanager.versions.access",
  "storage.objects.get",
  "storage.objects.create",
  "storage.objects.delete",
  "iam.serviceAccounts.actAs",
  "iam.serviceAccounts.getAccessToken",
  "iam.serviceAccounts.signBlob",
  "iam.serviceAccounts.signJwt",
  "cloudsql.instances.connect",
  "cloudsql.instances.login",
];

const SECRET_ENV_NAME_RE =
  /(secret|password|passwd|api[_-]?key|token|private[_-]?key|signing[_-]?key|webhook[_-]?secret|jwt|database[_-]?url|db[_-]?url)/i;

function isDeployOrCiAccount(saName: string): boolean {
  return /(infra[-_]?deploy|github[-_]?actions[-_]?deploy|deployer|ci[-_]?deploy|terraform|pulumi)/i.test(
    saName,
  );
}

function getArrayItems(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): PropertyValue[] {
  for (const k of keys) {
    const p = props[k];
    if (p?.kind === "array" && p.items) return p.items;
  }
  return [];
}

function getStringArray(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): string[] {
  return getArrayItems(props, ...keys)
    .map((item) =>
      item.kind === "literal" && typeof item.value === "string"
        ? item.value
        : item.raw?.replace(/^["'`]|["'`]$/g, "") ?? "",
    )
    .filter(Boolean);
}

export const GCP_PLATFORM_RULES: SecurityRule[] = [
  // === Cloud Run Services & Jobs ===

  defineRule({
    id: "GCP-RUN-001",
    title: "Cloud Run service allows direct internet ingress or *.run.app WAF bypass",
    description:
      "Cloud Run services fronted by a Load Balancer / Cloud Armor WAF should set `ingress: \"INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER\"` and `defaultUriDisabled: true` so attackers cannot bypass the WAF via the default `*.run.app` URL.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-284"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      const lbFrontedIds = new Set(
        graph.bindings
          .filter((b) => b.bindingSymbol?.startsWith("backend-service"))
          .map((b) => b.toResourceId),
      );

      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:cloudrun:service") continue;
        if (!isProdContext(res, graph, config)) continue;

        const ingress = getStringProp(res.properties, "ingress");
        const defaultUriDisabled = getBoolProp(res.properties, "defaultUriDisabled");

        if (ingress === "INGRESS_TRAFFIC_INTERNAL_ONLY") continue;

        const issues: string[] = [];
        if (ingress === "INGRESS_TRAFFIC_ALL" || !ingress) {
          issues.push(`ingress is "${ingress ?? "default (INGRESS_TRAFFIC_ALL)"}"`);
        }
        if (
          (lbFrontedIds.has(res.id) || ingress === "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER") &&
          defaultUriDisabled !== true
        ) {
          issues.push("`defaultUriDisabled: true` is not set (allows `*.run.app` bypass)");
        }
        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-RUN-001",
          title: "Cloud Run service allows direct internet ingress or *.run.app WAF bypass",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Run service "${res.id}" permits direct bypass: ${issues.join("; ")}.`,
          remediation:
            'Restrict ingress to `INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER` (or `INGRESS_TRAFFIC_INTERNAL_ONLY`) and set `defaultUriDisabled: true`.',
          docsUrl: ruleDocsUrl("GCP-RUN-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-284"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-RUN-002",
    title: "Cloud Run workload missing Direct VPC Egress (ALL_TRAFFIC)",
    description:
      "Cloud Run services and jobs should route egress through Direct VPC Egress (`ALL_TRAFFIC`) when private VPC networking is present so firewall rules and NAT controls apply to outbound traffic.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-918"] },
    evaluate(graph, config) {
      const hasVpc = graph.resources.some((r) => r.resourceType === "gcp:compute:network");
      if (!hasVpc) return [];

      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:cloudrun:service" && res.resourceType !== "gcp:cloudrun:job") {
          continue;
        }
        if (!isProdContext(res, graph, config)) continue;

        const tpl = getObjectProp(res.properties, "template");
        const vpcAccess = tpl
          ? getObjectProp(tpl, "vpcAccess")
          : getObjectProp(res.properties, "vpcAccess");
        const egress = vpcAccess ? getStringProp(vpcAccess, "egress") : undefined;
        if (egress === "ALL_TRAFFIC") continue;

        // Custom SqlJob / job wrappers that take `vpcAccess` directly
        if (JSON.stringify(res.properties).includes("ALL_TRAFFIC")) continue;

        findings.push({
          ruleId: "GCP-RUN-002",
          title: "Cloud Run workload missing Direct VPC Egress (ALL_TRAFFIC)",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Run workload "${res.id}" does not route all outbound traffic through Direct VPC Egress (\`vpcAccess.egress: "ALL_TRAFFIC"\`).`,
          remediation:
            'Configure `template.vpcAccess: { egress: "ALL_TRAFFIC", networkInterfaces: [...] }` so VPC firewall rules govern all outbound connections.',
          docsUrl: ruleDocsUrl("GCP-RUN-002"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-918"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-RUN-003",
    title: "Cloud Run service missing execution bounds or Gen2 sandbox",
    description:
      "Production Cloud Run services should set `maxInstanceCount`, container CPU/memory limits, and `EXECUTION_ENVIRONMENT_GEN2` to prevent DoS/billing blowup and strengthen workload isolation.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["A1.2", "CC6.6"], iso27001: ["A.8.6"], cwe: ["CWE-770"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:cloudrun:service") continue;
        if (!isProdContext(res, graph, config)) continue;

        const tpl = getObjectProp(res.properties, "template");
        if (!tpl) continue;

        const issues: string[] = [];
        const scaling = getObjectProp(tpl, "scaling");
        const maxInstances = scaling
          ? getNumberProp(scaling, "maxInstanceCount")
          : getNumberProp(res.properties, "maxInstances", "maxInstanceCount");
        if (maxInstances === undefined && !scaling) {
          issues.push("missing `template.scaling.maxInstanceCount`");
        }

        const execEnv = getStringProp(tpl, "executionEnvironment");
        if (execEnv && execEnv !== "EXECUTION_ENVIRONMENT_GEN2") {
          issues.push(`uses non-Gen2 executionEnvironment "${execEnv}"`);
        }

        const containers = getArrayItems(tpl, "containers");
        const firstContainer =
          containers[0]?.kind === "object" ? containers[0].properties : undefined;
        if (firstContainer && !firstContainer.resources) {
          issues.push("missing container `resources.limits`");
        }

        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-RUN-003",
          title: "Cloud Run service missing execution bounds or Gen2 sandbox",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Run service "${res.id}" lacks execution guardrails: ${issues.join("; ")}.`,
          remediation:
            'Set `template.scaling.maxInstanceCount`, `template.executionEnvironment: "EXECUTION_ENVIRONMENT_GEN2"`, and explicit container `resources.limits`.',
          docsUrl: ruleDocsUrl("GCP-RUN-003"),
          compliance: { soc2: ["A1.2", "CC6.6"], iso27001: ["A.8.6"], cwe: ["CWE-770"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-RUN-004",
    title: "Cloud Run container env passes plaintext secret literal instead of secretKeyRef",
    description:
      "Sensitive environment variables on Cloud Run containers must reference Secret Manager via `valueSource.secretKeyRef` rather than literal `value` strings.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-798"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:cloudrun:service" && res.resourceType !== "gcp:cloudrun:job") {
          continue;
        }
        const tpl = getObjectProp(res.properties, "template");
        const containers = tpl ? getArrayItems(tpl, "containers") : [];
        for (const c of containers) {
          if (c.kind !== "object" || !c.properties) continue;
          const envItems = getArrayItems(c.properties, "env");
          for (const item of envItems) {
            if (item.kind !== "object" || !item.properties) continue;
            const envName = getStringProp(item.properties, "name") ?? "";
            const literalVal = getStringProp(item.properties, "value");
            if (!envName || !literalVal || literalVal.length < 8) continue;
            if (!SECRET_ENV_NAME_RE.test(envName)) continue;
            if (/(?:_ID|_KEY_ID|_PUBLIC_KEY|_HEADER|_AUDIENCE)$/i.test(envName)) continue;

            findings.push({
              ruleId: "GCP-RUN-004",
              title: "Cloud Run container env passes plaintext secret literal instead of secretKeyRef",
              severity: "critical",
              provider: "gcp",
              resourceId: res.id,
              message: `Cloud Run workload "${res.id}" passes literal \`value\` for secret-named env var "${envName}".`,
              remediation:
                "Store the credential in Secret Manager and bind it via `valueSource: { secretKeyRef: { secret, version } }`.",
              docsUrl: ruleDocsUrl("GCP-RUN-004"),
              compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-798"] },
              span: item.span ?? res.source,
            });
          }
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-RUN-005",
    title: "Multiple Cloud Run workloads share a single runtime Service Account",
    description:
      "Sharing one service account across distinct services (e.g., public app, API, admin panel, background scheduler, migration jobs) widens blast radius so a compromise in one workload inherits every other workload's permissions.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
    evaluate(graph) {
      const saToWorkloads = new Map<string, ResourceNode[]>();
      const workloadById = new Map(
        graph.resources
          .filter(
            (r) =>
              r.resourceType === "gcp:cloudrun:service" ||
              r.resourceType === "gcp:cloudrun:job",
          )
          .map((r) => [r.id, r]),
      );

      for (const edge of graph.bindings) {
        if (edge.bindingSymbol !== "serviceAccount") continue;
        const workload = workloadById.get(edge.fromResourceId);
        if (!workload) continue;
        const list = saToWorkloads.get(edge.toResourceId) ?? [];
        if (!list.some((w) => w.id === workload.id)) list.push(workload);
        saToWorkloads.set(edge.toResourceId, list);
      }

      const findings: Finding[] = [];
      for (const [saId, workloads] of saToWorkloads.entries()) {
        if (workloads.length < 3) continue;
        const names = workloads.map((w) => w.id).join(", ");
        findings.push({
          ruleId: "GCP-RUN-005",
          title: "Multiple Cloud Run workloads share a single runtime Service Account",
          severity: "medium",
          provider: "gcp",
          resourceId: saId,
          message: `Service account "${saId}" is shared by ${workloads.length} Cloud Run workloads (${names}), violating per-workload least-privilege isolation.`,
          remediation:
            "Assign dedicated least-privilege service accounts to distinct security tiers (e.g. separate identities for admin, public app/API, scheduler, and DB migration jobs).",
          docsUrl: ruleDocsUrl("GCP-RUN-005"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
          span: workloads[0]?.source,
        });
      }
      return findings;
    },
  }),

  // === GCP IAM & Workload Identity Federation ===

  defineRule({
    id: "GCP-IAM-003",
    title: "Runtime Service Account granted dangerous project-wide IAM role",
    description:
      "Granting project-wide secret access, service account impersonation/admin, or Cloud Run/LB admin roles to runtime service accounts lets a compromised workload read unrelated secrets or escalate privileges across the project.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-269"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:iam:binding") continue;
        const kind = (getStringProp(res.properties, "kind") ?? "").toLowerCase();
        if (kind !== "project") continue;

        // Ignore explicit connector-project isolation grants
        if (/connectorproject/i.test(res.id)) continue;

        const role = (getStringProp(res.properties, "role") ?? "").toLowerCase();
        if (!DANGEROUS_RUNTIME_PROJECT_ROLES.has(role)) continue;

        const member =
          getStringProp(res.properties, "member") ??
          res.properties.member?.raw ??
          res.id;
        if (isDeployOrCiAccount(member) || isDeployOrCiAccount(res.id)) continue;

        findings.push({
          ruleId: "GCP-IAM-003",
          title: "Runtime Service Account granted dangerous project-wide IAM role",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Runtime identity binding "${res.id}" grants project-wide "${role}" to "${member}".`,
          remediation:
            "Scope secret/storage/service-account roles to individual resources (or a separate isolated connector project) rather than the entire GCP project.",
          docsUrl: ruleDocsUrl("GCP-IAM-003"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-269"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-IAM-004",
    title: "Transitive Service Account impersonation path reaches deploy/admin identity",
    description:
      "Multi-hop IAM impersonation or project-wide `serviceAccountAdmin` grants allow a compromised runtime service account to impersonate a CI/infrastructure deploy identity and take over the entire GCP project.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.3", "CC6.1"], iso27001: ["A.8.2", "A.5.15"], cwe: ["CWE-269"] },
    evaluate(graph) {
      const sas = graph.resources.filter((r) => r.resourceType === "gcp:iam:service-account");
      if (sas.length === 0) return [];

      const saIds = new Set(sas.map((s) => s.id));
      const deployIds = new Set(
        sas
          .filter((s) =>
            isDeployOrCiAccount(
              `${s.id} ${getStringProp(s.properties, "accountId", "displayName") ?? ""}`,
            ),
          )
          .map((s) => s.id),
      );
      if (deployIds.size === 0) return [];

      // Build directed SA-to-SA privilege escalation adjacency list
      const adj = new Map<string, Array<{ to: string; role: string; span?: Finding["span"] }>>();
      for (const edge of graph.bindings) {
        if (!saIds.has(edge.fromResourceId) || !saIds.has(edge.toResourceId)) continue;
        if (edge.grantedPrivilege !== "admin") continue;
        const list = adj.get(edge.fromResourceId) ?? [];
        list.push({
          to: edge.toResourceId,
          role: edge.bindingSymbol ?? "impersonate",
          span: edge.source,
        });
        adj.set(edge.fromResourceId, list);
      }

      const findings: Finding[] = [];
      for (const sa of sas) {
        if (deployIds.has(sa.id)) continue;
        // BFS from every non-deploy runtime SA to see if it can reach any deploy/admin SA
        const queue: Array<{ curr: string; path: string[]; firstSpan?: Finding["span"] }> = [
          { curr: sa.id, path: [sa.id] },
        ];
        const visited = new Set<string>([sa.id]);

        while (queue.length > 0) {
          const item = queue.shift()!;
          const neighbors = adj.get(item.curr) ?? [];
          for (const next of neighbors) {
            if (deployIds.has(next.to)) {
              const chain = [...item.path, `(${next.role}) -> ${next.to}`].join(" ");
              findings.push({
                ruleId: "GCP-IAM-004",
                title: "Transitive Service Account impersonation path reaches deploy/admin identity",
                severity: "critical",
                provider: "gcp",
                resourceId: sa.id,
                message: `Privilege escalation path from runtime SA "${sa.id}" to deploy identity "${next.to}": ${chain}.`,
                remediation:
                  "Remove project-wide `roles/iam.serviceAccountAdmin` / `tokenCreator` / `workloadIdentityUser` from runtime/provisioner SAs (move connector provisioning to a separate GCP project) so runtime identities cannot reach CI deploy accounts.",
                docsUrl: ruleDocsUrl("GCP-IAM-004"),
                compliance: { soc2: ["CC6.3", "CC6.1"], iso27001: ["A.8.2", "A.5.15"], cwe: ["CWE-269"] },
                span: item.firstSpan ?? next.span ?? sa.source,
              });
              visited.add(next.to);
              break;
            }
            if (!visited.has(next.to) && item.path.length < 5) {
              visited.add(next.to);
              queue.push({
                curr: next.to,
                path: [...item.path, `(${next.role}) -> ${next.to}`],
                firstSpan: item.firstSpan ?? next.span,
              });
            }
          }
        }
      }

      return findings;
    },
  }),

  defineRule({
    id: "GCP-IAM-005",
    title: "Custom IAM reader/plan role includes dangerous data-plane or impersonation permissions",
    description:
      "Read-only or infrastructure-plan custom IAM roles must not include secret-value read, object read/write, DB login, or service-account impersonation permissions.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:iam:custom-role") continue;
        const roleMeta = `${res.id} ${getStringProp(res.properties, "roleId", "title", "description") ?? ""}`.toLowerCase();
        if (!/(reader|plan|readonly|read-only|viewer|audit)/.test(roleMeta)) continue;

        const perms = getStringArray(res.properties, "permissions", "includedPermissions");
        const bad = perms.filter((p) =>
          DANGEROUS_READER_PERMISSIONS.some((d) => p.toLowerCase() === d.toLowerCase()),
        );
        if (bad.length === 0) continue;

        findings.push({
          ruleId: "GCP-IAM-005",
          title: "Custom IAM reader/plan role includes dangerous data-plane or impersonation permissions",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Custom reader role "${res.id}" grants privileged data-plane/impersonation permissions: ${bad.join(", ")}.`,
          remediation:
            "Remove data-plane and impersonation permissions from read-only/plan custom roles.",
          docsUrl: ruleDocsUrl("GCP-IAM-005"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-IAM-006",
    title: "Static GCP Service Account key created instead of keyless Workload Identity",
    description:
      "Long-lived JSON Service Account keys are a top credential-leak vector; prefer Workload Identity Federation or short-lived token impersonation.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-798"] },
    evaluate(graph) {
      return graph.resources
        .filter((r) => r.resourceType === "gcp:iam:service-account-key")
        .map((res) => ({
          ruleId: "GCP-IAM-006",
          title: "Static GCP Service Account key created instead of keyless Workload Identity",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Resource "${res.id}" creates a static GCP Service Account key.`,
          remediation:
            "Replace static `IAM.ServiceAccountKey` credentials with Workload Identity Federation (`IAM.WorkloadIdentityPool` / `WorkloadIdentityProvider`) or keyless SA impersonation.",
          docsUrl: ruleDocsUrl("GCP-IAM-006"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-798"] },
          span: res.source,
        }));
    },
  }),

  defineRule({
    id: "GCP-WIF-001",
    title: "GCP Workload Identity Provider missing attributeCondition",
    description:
      "Without an `attributeCondition` (e.g., `assertion.repository_owner=='my-org'`), any external repository or tenant on the OIDC issuer can exchange tokens against the pool.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.5.15"], cwe: ["CWE-287"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:iam:workload-identity-provider") continue;
        const cond = getStringProp(res.properties, "attributeCondition");
        if (cond && cond.trim().length > 0) continue;

        findings.push({
          ruleId: "GCP-WIF-001",
          title: "GCP Workload Identity Provider missing attributeCondition",
          severity: "critical",
          provider: "gcp",
          resourceId: res.id,
          message: `Workload Identity Provider "${res.id}" does not define an \`attributeCondition\`.`,
          remediation:
            'Restrict token exchange with an explicit `attributeCondition` (e.g., `"assertion.repository_owner==\'your-org\'"`).',
          docsUrl: ruleDocsUrl("GCP-WIF-001"),
          compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.5.15"], cwe: ["CWE-287"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-WIF-002",
    title: "Production Workload Identity binding trusts entire repository/owner instead of branch or environment",
    description:
      "Binding `roles/iam.workloadIdentityUser` to `attribute.repository` or `attribute.repository_owner` allows any branch or workflow with `id-token: write` to impersonate a production deploy account.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.1", "CC8.1"], iso27001: ["A.5.15", "A.8.32"], cwe: ["CWE-287"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:iam:binding") continue;
        if (!isProdContext(res, graph, config)) continue;

        const role = (getStringProp(res.properties, "role") ?? "").toLowerCase();
        if (role !== "roles/iam.workloadidentityuser") continue;

        const memberVal = res.properties.member;
        // Skip conditional expressions that already branch to an environment/main subject
        if (
          memberVal?.kind === "dynamic" &&
          /deployerSubject|repository_ref|environment|refs\/heads\/main/.test(
            memberVal.raw ?? "",
          )
        ) {
          continue;
        }
        const memberStr =
          (memberVal?.kind === "literal" && typeof memberVal.value === "string"
            ? memberVal.value
            : memberVal?.raw) ?? "";
        if (
          /principalSet:\/\/.*\/attribute\.(?:repository|repository_owner)\//.test(memberStr) &&
          !/attribute\.repository_ref|\/subject\/.*environment:/.test(memberStr)
        ) {
          findings.push({
            ruleId: "GCP-WIF-002",
            title: "Production Workload Identity binding trusts entire repository/owner instead of branch or environment",
            severity: "high",
            provider: "gcp",
            resourceId: res.id,
            message: `Workload Identity binding "${res.id}" trusts a broad repository/owner principalSet without branch or environment scoping.`,
            remediation:
              "Scope production deploy bindings to `principal://.../subject/repo:<org>/<repo>:environment:<env>` or `attribute.repository_ref/<org>/<repo>@refs/heads/main`.",
            docsUrl: ruleDocsUrl("GCP-WIF-002"),
            compliance: { soc2: ["CC6.1", "CC8.1"], iso27001: ["A.5.15", "A.8.32"], cwe: ["CWE-287"] },
            span: res.source,
          });
        }
      }
      return findings;
    },
  }),

  // === Edge: Load Balancer, TLS, Cloud Armor WAF & CDN ===

  defineRule({
    id: "GCP-LB-001",
    title: "GCP HTTPS Proxy missing SSL Policy or SSL Policy permits weak TLS/ciphers",
    description:
      "GCP TargetHttpsProxy defaults to TLS 1.0 (`COMPATIBLE`) unless an explicit `Compute.SslPolicy` with `minTlsVersion: \"TLS_1_2\"` and `profile: \"RESTRICTED\"` is attached.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-327"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType === "gcp:compute:target-https-proxy") {
          if (!res.properties.sslPolicy) {
            findings.push({
              ruleId: "GCP-LB-001",
              title: "GCP HTTPS Proxy missing SSL Policy or SSL Policy permits weak TLS/ciphers",
              severity: "high",
              provider: "gcp",
              resourceId: res.id,
              message: `TargetHttpsProxy "${res.id}" does not attach an explicit \`sslPolicy\` (defaults to TLS 1.0 / COMPATIBLE).`,
              remediation:
                'Attach a `Compute.SslPolicy` configured with `minTlsVersion: "TLS_1_2"` and `profile: "RESTRICTED"`.',
              docsUrl: ruleDocsUrl("GCP-LB-001"),
              compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-327"] },
              span: res.source,
            });
          }
        } else if (res.resourceType === "gcp:compute:ssl-policy") {
          const minTls = getStringProp(res.properties, "minTlsVersion");
          const profile = getStringProp(res.properties, "profile");
          if (minTls !== "TLS_1_2" || (profile !== "RESTRICTED" && profile !== "CUSTOM")) {
            findings.push({
              ruleId: "GCP-LB-001",
              title: "GCP HTTPS Proxy missing SSL Policy or SSL Policy permits weak TLS/ciphers",
              severity: "high",
              provider: "gcp",
              resourceId: res.id,
              message: `Compute.SslPolicy "${res.id}" uses minTlsVersion="${minTls ?? "default"}" and profile="${profile ?? "default"}" (weak TLS/CBC-SHA1 suites allowed).`,
              remediation:
                'Set `minTlsVersion: "TLS_1_2"` and `profile: "RESTRICTED"` to enforce AEAD TLS 1.2+ ciphers.',
              docsUrl: ruleDocsUrl("GCP-LB-001"),
              compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-327"] },
              span: res.source,
            });
          }
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-LB-002",
    title: "GCP HTTP Proxy routes traffic without HTTPS redirect",
    description:
      "Port-80 TargetHttpProxy instances should point to a UrlMap with `defaultUrlRedirect: { httpsRedirect: true }` rather than serving unencrypted backends.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-319"] },
    evaluate(graph) {
      const httpProxies = graph.resources.filter(
        (r) => r.resourceType === "gcp:compute:target-http-proxy",
      );
      if (httpProxies.length === 0) return [];
      const urlMaps = graph.resources.filter((r) => r.resourceType === "gcp:compute:url-map");
      const hasRedirectMap = urlMaps.some((u) => {
        const redir = getObjectProp(u.properties, "defaultUrlRedirect");
        return Boolean(redir && getBoolProp(redir, "httpsRedirect") === true);
      });
      if (hasRedirectMap) return [];

      return httpProxies.map((proxy) => ({
        ruleId: "GCP-LB-002",
        title: "GCP HTTP Proxy routes traffic without HTTPS redirect",
        severity: "medium",
        provider: "gcp",
        resourceId: proxy.id,
        message: `TargetHttpProxy "${proxy.id}" has no UrlMap configured with \`defaultUrlRedirect: { httpsRedirect: true }\`.`,
        remediation:
          "Point the HTTP proxy to a redirect-only `Compute.UrlMap` with `defaultUrlRedirect: { httpsRedirect: true, redirectResponseCode: \"MOVED_PERMANENTLY_DEFAULT\" }`.",
        docsUrl: ruleDocsUrl("GCP-LB-002"),
        compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-319"] },
        span: proxy.source,
      }));
    },
  }),

  defineRule({
    id: "GCP-LB-003",
    title: "GCP HTTPS Proxy does not disable TLS 0-RTT early data",
    description:
      "TLS 1.3 early data (0-RTT) is vulnerable to replay attacks on mutating endpoints unless explicitly disabled (`tlsEarlyData: \"DISABLED\"`).",
    severity: "low",
    provider: "gcp",
    compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-294"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:compute:target-https-proxy") continue;
        const earlyData = getStringProp(res.properties, "tlsEarlyData")?.toUpperCase();
        if (earlyData === "DISABLED") continue;

        findings.push({
          ruleId: "GCP-LB-003",
          title: "GCP HTTPS Proxy does not disable TLS 0-RTT early data",
          severity: "low",
          provider: "gcp",
          resourceId: res.id,
          message: `TargetHttpsProxy "${res.id}" does not set \`tlsEarlyData: "DISABLED"\`.`,
          remediation: 'Add `tlsEarlyData: "DISABLED"` on `Compute.TargetHttpsProxy`.',
          docsUrl: ruleDocsUrl("GCP-LB-003"),
          compliance: { soc2: ["CC6.7"], iso27001: ["A.8.24"], cwe: ["CWE-294"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-WAF-001",
    title: "External GCP BackendService missing Cloud Armor WAF or access logging",
    description:
      "External Load Balancer backend services should attach a Cloud Armor `securityPolicy` and enable access logging (`logSampleRate > 0` or `logConfig.enable: true`).",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.20", "A.8.15"], cwe: ["CWE-693"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:compute:backend-service") continue;
        const issues: string[] = [];

        const hasSecurityPolicy = Boolean(res.properties.securityPolicy);
        if (!hasSecurityPolicy) {
          issues.push("missing Cloud Armor `securityPolicy`");
        }

        const logCfg = getObjectProp(res.properties, "logConfig");
        const logRate = getNumberProp(res.properties, "logSampleRate");
        const logDisabled =
          logRate === 0 || (logCfg && getBoolProp(logCfg, "enable") === false);
        if (logDisabled) {
          issues.push("access logging is disabled");
        }

        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-WAF-001",
          title: "External GCP BackendService missing Cloud Armor WAF or access logging",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `BackendService "${res.id}" has edge protection gaps: ${issues.join("; ")}.`,
          remediation:
            "Attach a `Compute.SecurityPolicy` with OWASP CRS & rate limiting and enable access logging (`logSampleRate: 1` or `logConfig: { enable: true }`).",
          docsUrl: ruleDocsUrl("GCP-WAF-001"),
          compliance: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.20", "A.8.15"], cwe: ["CWE-693"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-WAF-002",
    title: "Cloud Armor SecurityPolicy misconfiguration (preview mode, throttle shadowing, or RE2 capture)",
    description:
      "Production Cloud Armor policies must not leave rules in `preview: true`, place `throttle` rules at lower priority numbers than OWASP `deny` rules (which short-circuits evaluation), or use RE2 capturing groups `(...)` in CEL `.matches(...)`.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-693"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:compute:security-policy") continue;
        if (!isProdContext(res, graph, config)) continue;

        const rules = getArrayItems(res.properties, "rules");
        const issues: string[] = [];
        let minThrottlePriority = Number.POSITIVE_INFINITY;
        let maxDenyPriority = -1;

        for (const ruleItem of rules) {
          if (ruleItem.kind !== "object" || !ruleItem.properties) continue;
          const action = getStringProp(ruleItem.properties, "action") ?? "";
          const priority = getNumberProp(ruleItem.properties, "priority");
          const preview = getBoolProp(ruleItem.properties, "preview");

          if (preview === true && action !== "allow") {
            issues.push(`rule at priority ${priority ?? "?"} is left in \`preview: true\` mode`);
          }
          if (action === "throttle" && priority !== undefined) {
            minThrottlePriority = Math.min(minThrottlePriority, priority);
          }
          if (action.startsWith("deny") && priority !== undefined && priority < 2147483647) {
            maxDenyPriority = Math.max(maxDenyPriority, priority);
          }

          const rawRule = JSON.stringify(ruleItem.properties);
          const matchCalls = rawRule.match(/\.matches\s*\(\s*'([^']+)'\s*\)/g) ?? [];
          for (const mc of matchCalls) {
            const regexBody = mc.slice(mc.indexOf("'") + 1, mc.lastIndexOf("'"));
            // Detect unescaped capturing group `(` not followed by `?:`
            if (/(?<!\\)\((?!\?:)/.test(regexBody)) {
              issues.push(`CEL .matches() contains RE2 capturing group in "${regexBody}" (use non-capturing \`(?:...)\`)`);
            }
          }
        }

        if (minThrottlePriority < maxDenyPriority) {
          issues.push(
            `throttle rule (priority ${minThrottlePriority}) precedes deny rule (priority ${maxDenyPriority}), short-circuiting OWASP evaluation`,
          );
        }

        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-WAF-002",
          title: "Cloud Armor SecurityPolicy misconfiguration (preview mode, throttle shadowing, or RE2 capture)",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Armor policy "${res.id}" has rule misconfigurations: ${issues.join("; ")}.`,
          remediation:
            "Set `preview: false` in production, place OWASP `deny` rules at lower priority numbers than `throttle` rules, and use non-capturing `(?:...)` in CEL regexes.",
          docsUrl: ruleDocsUrl("GCP-WAF-002"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-693"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-CDN-001",
    title: "GCP CDN BackendBucket missing security response headers",
    description:
      "Public CDN BackendBuckets serving static or user-uploaded assets should set `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy` via `customResponseHeaders`.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["CC6.6", "CC6.7"], iso27001: ["A.8.20"], cwe: ["CWE-693"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:compute:backend-bucket") continue;
        const headers = getStringArray(res.properties, "customResponseHeaders").join("\n").toLowerCase();
        const missing: string[] = [];
        if (!headers.includes("strict-transport-security")) missing.push("Strict-Transport-Security");
        if (!headers.includes("x-content-type-options")) missing.push("X-Content-Type-Options");
        if (!headers.includes("content-security-policy")) missing.push("Content-Security-Policy");
        if (missing.length === 0) continue;

        findings.push({
          ruleId: "GCP-CDN-001",
          title: "GCP CDN BackendBucket missing security response headers",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `BackendBucket "${res.id}" is missing security response header(s): ${missing.join(", ")}.`,
          remediation:
            "Add `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy` to `customResponseHeaders`.",
          docsUrl: ruleDocsUrl("GCP-CDN-001"),
          compliance: { soc2: ["CC6.6", "CC6.7"], iso27001: ["A.8.20"], cwe: ["CWE-693"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  // === VPC Networking, Subnets, Firewalls & NAT ===

  defineRule({
    id: "GCP-NET-001",
    title: "GCP VPC Network uses auto-mode subnets instead of custom-mode",
    description:
      "Auto-mode VPCs create predictable default subnets in every GCP region; production networks should explicitly set `autoCreateSubnetworks: false`.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.22"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:compute:network") continue;
        if (getBoolProp(res.properties, "autoCreateSubnetworks") === false) continue;

        findings.push({
          ruleId: "GCP-NET-001",
          title: "GCP VPC Network uses auto-mode subnets instead of custom-mode",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Compute.Network "${res.id}" does not set \`autoCreateSubnetworks: false\`.`,
          remediation: "Set `autoCreateSubnetworks: false` and declare explicit segmented subnetworks.",
          docsUrl: ruleDocsUrl("GCP-NET-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.22"], cwe: ["CWE-284"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-NET-002",
    title: "GCP Subnetwork missing VPC Flow Logs or airgap subnet enables Private Google Access",
    description:
      "Subnetworks should enable VPC Flow Logs (`logConfig.enable: true`), and airgapped/zero-egress subnets must disable `privateIpGoogleAccess`.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["CC7.2", "CC6.6"], iso27001: ["A.8.15", "A.8.22"], cwe: ["CWE-778"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:compute:subnetwork") continue;
        const issues: string[] = [];

        const logCfg = getObjectProp(res.properties, "logConfig");
        const flowEnabled = logCfg ? getBoolProp(logCfg, "enable") : undefined;
        if (flowEnabled !== true) {
          issues.push("VPC Flow Logs (`logConfig.enable: true`) not enabled");
        }

        const label = `${res.id} ${getStringProp(res.properties, "name", "description") ?? ""}`.toLowerCase();
        const pga = getBoolProp(res.properties, "privateIpGoogleAccess");
        if (/(airgap|zero[-_]?egress|isolated)/.test(label) && pga === true) {
          issues.push("airgapped subnet enables `privateIpGoogleAccess: true`");
        }

        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-NET-002",
          title: "GCP Subnetwork missing VPC Flow Logs or airgap subnet enables Private Google Access",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Compute.Subnetwork "${res.id}" has networking gaps: ${issues.join("; ")}.`,
          remediation:
            "Set `logConfig: { enable: true }` on all subnetworks and `privateIpGoogleAccess: false` on airgapped sandboxes.",
          docsUrl: ruleDocsUrl("GCP-NET-002"),
          compliance: { soc2: ["CC7.2", "CC6.6"], iso27001: ["A.8.15", "A.8.22"], cwe: ["CWE-778"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-NET-003",
    title: "GCP VPC Firewall permits broad ingress, skips deny logging, or shadows egress deny rules",
    description:
      "VPC firewalls must not open `0.0.0.0/0` ingress on sensitive ports, should log denied traffic, and must evaluate RFC1918/metadata deny rules at lower priority numbers than allow-internet egress rules.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.22", "A.8.15"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      const firewalls = graph.resources.filter((r) => r.resourceType === "gcp:compute:firewall");

      let minUntrustedAllowPriority = Number.POSITIVE_INFINITY;
      let maxUntrustedDenyPriority = -1;
      let untrustedDenyRule: ResourceNode | undefined;

      for (const fw of firewalls) {
        const direction = (getStringProp(fw.properties, "direction") ?? "INGRESS").toUpperCase();
        const priority = getNumberProp(fw.properties, "priority") ?? 1000;
        const allowed = getArrayItems(fw.properties, "allowed");
        const denied = getArrayItems(fw.properties, "denied");
        const srcRanges = getStringArray(fw.properties, "sourceRanges");
        const dstRanges = getStringArray(fw.properties, "destinationRanges");
        const tags = getStringArray(fw.properties, "targetTags");

        if (direction === "INGRESS" && allowed.length > 0 && srcRanges.includes("0.0.0.0/0")) {
          const rawAllowed = JSON.stringify(allowed);
          if (/"22"|"3389"|"5432"|"3306"|"all"/i.test(rawAllowed)) {
            findings.push({
              ruleId: "GCP-NET-003",
              title: "GCP VPC Firewall permits broad ingress, skips deny logging, or shadows egress deny rules",
              severity: "high",
              provider: "gcp",
              resourceId: fw.id,
              message: `Ingress firewall "${fw.id}" allows \`0.0.0.0/0\` on sensitive port/protocol.`,
              remediation: "Restrict `sourceRanges` to explicit CIDR blocks or IAP/health-check ranges.",
              docsUrl: ruleDocsUrl("GCP-NET-003"),
              compliance: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.22", "A.8.15"], cwe: ["CWE-284"] },
              span: fw.source,
            });
          }
        }

        if (denied.length > 0) {
          const logCfg = getObjectProp(fw.properties, "logConfig");
          const logEnabled = logCfg ? getBoolProp(logCfg, "enable") : getBoolProp(fw.properties, "log");
          if (logEnabled === false) {
            findings.push({
              ruleId: "GCP-NET-003",
              title: "GCP VPC Firewall permits broad ingress, skips deny logging, or shadows egress deny rules",
              severity: "high",
              provider: "gcp",
              resourceId: fw.id,
              message: `Deny firewall rule "${fw.id}" disables firewall logging.`,
              remediation: "Enable `logConfig: { enable: true }` on deny firewall rules for intrusion detection.",
              docsUrl: ruleDocsUrl("GCP-NET-003"),
              compliance: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.22", "A.8.15"], cwe: ["CWE-284"] },
              span: fw.source,
            });
          }
        }

        const isUntrusted = tags.some((t) => t.toLowerCase().includes("untrusted"));
        if (direction === "EGRESS" && isUntrusted) {
          if (allowed.length > 0 && dstRanges.includes("0.0.0.0/0")) {
            minUntrustedAllowPriority = Math.min(minUntrustedAllowPriority, priority);
          }
          if (denied.length > 0 && dstRanges.some((r) => r.startsWith("10.") || r.startsWith("169.254."))) {
            maxUntrustedDenyPriority = Math.max(maxUntrustedDenyPriority, priority);
            untrustedDenyRule = fw;
          }
        }
      }

      if (untrustedDenyRule && maxUntrustedDenyPriority >= minUntrustedAllowPriority) {
        findings.push({
          ruleId: "GCP-NET-003",
          title: "GCP VPC Firewall permits broad ingress, skips deny logging, or shadows egress deny rules",
          severity: "high",
          provider: "gcp",
          resourceId: untrustedDenyRule.id,
          message: `Untrusted egress deny rule "${untrustedDenyRule.id}" (priority ${maxUntrustedDenyPriority}) is shadowed by an allow-internet rule at priority ${minUntrustedAllowPriority}.`,
          remediation:
            "Give RFC1918/metadata deny rules a strictly lower priority number than allow-internet egress rules.",
          docsUrl: ruleDocsUrl("GCP-NET-003"),
          compliance: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.22", "A.8.15"], cwe: ["CWE-284"] },
          span: untrustedDenyRule.source,
        });
      }

      return findings;
    },
  }),

  defineRule({
    id: "GCP-NET-004",
    title: "GCP Cloud NAT Router missing NAT logging or mixes untrusted and core subnets",
    description:
      "Cloud Router NAT gateways should enable `logConfig: { enable: true }` for outbound forensics, and untrusted/sandbox subnets should not share a NAT router/IP with core DMZ or backend subnets.",
    severity: "low",
    provider: "gcp",
    compliance: { soc2: ["CC7.2", "CC6.6"], iso27001: ["A.8.15", "A.8.22"], cwe: ["CWE-778"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:compute:router") continue;
        const nats = getArrayItems(res.properties, "nats");
        if (nats.length === 0) continue;

        for (const nat of nats) {
          if (nat.kind !== "object" || !nat.properties) continue;
          const issues: string[] = [];
          const logCfg = getObjectProp(nat.properties, "logConfig");
          if (!logCfg || getBoolProp(logCfg, "enable") !== true) {
            issues.push("missing `logConfig: { enable: true }`");
          }

          const rawNat = JSON.stringify(nat.properties).toLowerCase();
          const hasUntrusted = /untrusted|sandbox/.test(rawNat);
          const hasCore = /\bdmz\b|\bbackend\b|\bcore\b/.test(rawNat);
          if (hasUntrusted && hasCore) {
            issues.push("shares one NAT router/IP between untrusted/sandbox and core/DMZ subnets");
          }

          if (issues.length === 0) continue;

          findings.push({
            ruleId: "GCP-NET-004",
            title: "GCP Cloud NAT Router missing NAT logging or mixes untrusted and core subnets",
            severity: "low",
            provider: "gcp",
            resourceId: res.id,
            message: `Compute.Router "${res.id}" has Cloud NAT hardening gaps: ${issues.join("; ")}.`,
            remediation:
              'Enable `logConfig: { enable: true, filter: "ALL" }` and dedicate a separate NAT router/IP for untrusted/sandbox subnets.',
            docsUrl: ruleDocsUrl("GCP-NET-004"),
            compliance: { soc2: ["CC7.2", "CC6.6"], iso27001: ["A.8.15", "A.8.22"], cwe: ["CWE-778"] },
            span: res.source,
          });
        }
      }
      return findings;
    },
  }),

  // === Cloud SQL, Storage CORS & Scheduler ===

  defineRule({
    id: "GCP-SQL-002",
    title: "Production GCP Cloud SQL missing deletion protection or backup retention on delete",
    description:
      "Production Cloud SQL instances should enable `deletionProtectionEnabled` and retain automated backups (`retainBackupsOnDelete: true`) to prevent irreversible database loss.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:sql:instance") continue;
        if (!isProdContext(res, graph, config)) continue;

        const issues: string[] = [];
        const delProt = getBoolProp(res.properties, "deletionProtectionEnabled", "deletionProtection");
        const removalPolicy = getStringProp(res.properties, "removalPolicy")?.toLowerCase();
        if (delProt === false && removalPolicy !== "protect") {
          issues.push("`deletionProtectionEnabled` is disabled");
        }
        if (getBoolProp(res.properties, "retainBackupsOnDelete") === false) {
          issues.push("`retainBackupsOnDelete` is disabled");
        }

        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-SQL-002",
          title: "Production GCP Cloud SQL missing deletion protection or backup retention on delete",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud SQL instance "${res.id}" lacks production durability settings: ${issues.join("; ")}.`,
          remediation:
            "Set `deletionProtectionEnabled: true`, `retainBackupsOnDelete: true`, and `availabilityType: \"REGIONAL\"` for production Cloud SQL.",
          docsUrl: ruleDocsUrl("GCP-SQL-002"),
          compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-SQL-003",
    title: "GCP Cloud SQL instance missing password policy",
    description:
      "Cloud SQL instances should enable `passwordPolicy: { enabled: true, minLength: 16 }` to enforce strong database credentials.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.5.17"], cwe: ["CWE-521"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:sql:instance") continue;
        if (!isProdContext(res, graph, config)) continue;

        const pwPolicy = getObjectProp(res.properties, "passwordPolicy");
        if (pwPolicy && getBoolProp(pwPolicy, "enabled") === true) continue;

        findings.push({
          ruleId: "GCP-SQL-003",
          title: "GCP Cloud SQL instance missing password policy",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud SQL instance "${res.id}" does not enable \`passwordPolicy.enabled: true\`.`,
          remediation:
            'Configure `passwordPolicy: { enabled: true, minLength: 16, complexity: "COMPLEXITY_DEFAULT" }`.',
          docsUrl: ruleDocsUrl("GCP-SQL-003"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.5.17"], cwe: ["CWE-521"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-GCS-003",
    title: "GCP Cloud Storage Bucket permits wildcard CORS with mutating methods",
    description:
      "Allowing `origin: [\"*\"]` together with `PUT`, `POST`, or `DELETE` in GCS CORS lets any website issue cross-origin write requests.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-942"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:gcs:bucket") continue;
        const corsRules = getArrayItems(res.properties, "cors");
        let hasWildcardWrite = false;
        for (const rule of corsRules) {
          if (rule.kind !== "object" || !rule.properties) continue;
          const origins = getStringArray(rule.properties, "origin", "origins");
          const methods = getStringArray(rule.properties, "method", "methods").map((m) =>
            m.toUpperCase(),
          );
          if (
            origins.includes("*") &&
            methods.some((m) => m === "PUT" || m === "POST" || m === "DELETE" || m === "*")
          ) {
            hasWildcardWrite = true;
          }
        }
        if (!hasWildcardWrite) continue;

        findings.push({
          ruleId: "GCP-GCS-003",
          title: "GCP Cloud Storage Bucket permits wildcard CORS with mutating methods",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Storage Bucket "${res.id}" allows wildcard CORS \`origin: ["*"]\` with write HTTP methods.`,
          remediation: "Restrict CORS `origin` to explicit trusted application origins.",
          docsUrl: ruleDocsUrl("GCP-GCS-003"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-942"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-SCHED-001",
    title: "GCP Cloud Scheduler HTTP target uses plaintext http:// or lacks OIDC/OAuth authentication",
    description:
      "Cloud Scheduler HTTP jobs should invoke HTTPS endpoints with an explicit `oidcToken` or `oauthToken` bound to a dedicated service account.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.1", "CC6.7"], iso27001: ["A.8.24", "A.5.15"], cwe: ["CWE-306"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:cloudscheduler:job") continue;
        const httpTarget = getObjectProp(res.properties, "httpTarget");
        if (!httpTarget) continue;

        const issues: string[] = [];
        const uri = getStringProp(httpTarget, "uri") ?? httpTarget.uri?.raw ?? "";
        if (/^["'`]?http:\/\//i.test(uri)) {
          issues.push("target `uri` uses plaintext `http://`");
        }
        const hasAuth = Boolean(httpTarget.oauthToken || httpTarget.oidcToken);
        if (!hasAuth) {
          issues.push("missing `oauthToken` or `oidcToken` authentication");
        }
        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-SCHED-001",
          title: "GCP Cloud Scheduler HTTP target uses plaintext http:// or lacks OIDC/OAuth authentication",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `CloudScheduler.Job "${res.id}" has insecure HTTP target configuration: ${issues.join("; ")}.`,
          remediation:
            "Use `https://` and attach `oauthToken` or `oidcToken` with a dedicated least-privilege `serviceAccountEmail`.",
          docsUrl: ruleDocsUrl("GCP-SCHED-001"),
          compliance: { soc2: ["CC6.1", "CC6.7"], iso27001: ["A.8.24", "A.5.15"], cwe: ["CWE-306"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  // === Artifact Registry, Secret Manager & IAP ===

  defineRule({
    id: "GCP-AR-001",
    title: "GCP Artifact Registry repository allows public access or lacks removal protection",
    description:
      "Production Artifact Registry repositories hold container images and release artifacts; they must block public IAM principals (`allUsers`) and enable `RemovalPolicy.protect()` / `retain()`.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.1", "A1.2"], iso27001: ["A.8.8", "A.8.13"], cwe: ["CWE-284"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      const repos = graph.resources.filter(
        (r) => r.resourceType === "gcp:artifactregistry:repository",
      );
      const iamBindings = graph.resources.filter((r) => r.resourceType === "gcp:iam:binding");

      for (const repo of repos) {
        const issues: string[] = [];
        if (isProdContext(repo, graph, config)) {
          const policy = getStringProp(repo.properties, "removalPolicy")?.toLowerCase();
          if (policy !== "protect" && policy !== "retain") {
            issues.push("missing `RemovalPolicy.protect()` / `retain()`");
          }
        }

        const repoIdLower = repo.id.toLowerCase();
        const hasPublicIam = iamBindings.some((b) => {
          const kind = (getStringProp(b.properties, "kind") ?? "").toLowerCase();
          if (kind !== "artifactregistry.repository") return false;
          const member = b.properties.member?.raw ?? getStringProp(b.properties, "member") ?? "";
          if (!/\ballUsers\b|\ballAuthenticatedUsers\b/.test(member)) return false;
          return b.id.toLowerCase().includes(repoIdLower) || repos.length === 1;
        });
        if (hasPublicIam) {
          issues.push("grants public IAM access (`allUsers` / `allAuthenticatedUsers`)");
        }

        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-AR-001",
          title: "GCP Artifact Registry repository allows public access or lacks removal protection",
          severity: "high",
          provider: "gcp",
          resourceId: repo.id,
          message: `ArtifactRegistry.Repository "${repo.id}" has hardening gaps: ${issues.join("; ")}.`,
          remediation:
            "Pipe production Artifact Registry repositories with `RemovalPolicy.protect()` / `retain()` and restrict IAM bindings to dedicated deploy/runtime service accounts.",
          docsUrl: ruleDocsUrl("GCP-AR-001"),
          compliance: { soc2: ["CC6.1", "A1.2"], iso27001: ["A.8.8", "A.8.13"], cwe: ["CWE-284"] },
          span: repo.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-SM-001",
    title: "GCP Secret Manager secret lacks removal protection or writes secret payload into unencrypted state",
    description:
      "Production `SecretManager.Secret` containers should be protected with `RemovalPolicy.protect()` / `retain()`, and `SecretManager.SecretVersion` / `SQL.User` should not declare raw secret payloads when the Alchemy stack lacks state encryption.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.1", "A1.2"], iso27001: ["A.8.24", "A.8.13"], cwe: ["CWE-312"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      const stackHasEncryption = graph.stacks.some((s) => s.hasStateEncryption);

      for (const res of graph.resources) {
        if (res.resourceType === "gcp:secretmanager:secret") {
          if (!isProdContext(res, graph, config)) continue;
          const policy = getStringProp(res.properties, "removalPolicy")?.toLowerCase();
          if (policy !== "protect" && policy !== "retain") {
            findings.push({
              ruleId: "GCP-SM-001",
              title: "GCP Secret Manager secret lacks removal protection or writes secret payload into unencrypted state",
              severity: "high",
              provider: "gcp",
              resourceId: res.id,
              message: `SecretManager.Secret "${res.id}" lacks \`RemovalPolicy.protect()\` / \`retain()\` in production.`,
              remediation:
                "Protect production secrets with `.pipe(RemovalPolicy.protect())` (or `retain()`) so stack refactors cannot delete live credentials.",
              docsUrl: ruleDocsUrl("GCP-SM-001"),
              compliance: { soc2: ["CC6.1", "A1.2"], iso27001: ["A.8.24", "A.8.13"], cwe: ["CWE-312"] },
              span: res.source,
            });
          }
        } else if (
          (res.resourceType === "gcp:secretmanager:secret-version" ||
            res.resourceType === "gcp:sql:user") &&
          !stackHasEncryption
        ) {
          const hasSecretPayload = Boolean(
            res.properties.secretData ||
              res.properties.payload ||
              res.properties.password,
          );
          if (!hasSecretPayload) continue;

          findings.push({
            ruleId: "GCP-SM-001",
            title: "GCP Secret Manager secret lacks removal protection or writes secret payload into unencrypted state",
            severity: "high",
            provider: "gcp",
            resourceId: res.id,
            message: `${res.resourceType} "${res.id}" declares a secret payload/password in an Alchemy stack without \`StateEncryption\`, persisting credentials into state.`,
            remediation:
              "Manage secret values out-of-band (`gcloud secrets versions add` / `gcloud sql users set-password`) or enable Alchemy `StateEncryption`.",
            docsUrl: ruleDocsUrl("GCP-SM-001"),
            compliance: { soc2: ["CC6.1", "A1.2"], iso27001: ["A.8.24", "A.8.13"], cwe: ["CWE-312"] },
            span: res.source,
          });
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-IAP-001",
    title: "GCP admin backend missing Identity-Aware Proxy (IAP) or IAP Cloud Run wiring misconfigured",
    description:
      "Admin Load Balancer backend services should enable Identity-Aware Proxy (`iapEnabled: true`), and IAP-fronted Cloud Run services must disable unauthenticated invocation (`invokerIamDisabled: false`) and grant `roles/run.invoker` to `gcp-sa-iap`.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.5.15", "A.8.20"], cwe: ["CWE-306"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      const runById = new Map(
        graph.resources
          .filter((r) => r.resourceType === "gcp:cloudrun:service")
          .map((r) => [r.id, r]),
      );
      const iamBindings = graph.resources.filter((r) => r.resourceType === "gcp:iam:binding");

      for (const backend of graph.resources) {
        if (backend.resourceType !== "gcp:compute:backend-service") continue;
        const isAdmin = /admin/i.test(backend.id);
        const iapEnabled = getBoolProp(backend.properties, "iapEnabled") === true;

        if (isAdmin && !iapEnabled) {
          findings.push({
            ruleId: "GCP-IAP-001",
            title: "GCP admin backend missing Identity-Aware Proxy (IAP) or IAP Cloud Run wiring misconfigured",
            severity: "high",
            provider: "gcp",
            resourceId: backend.id,
            message: `Admin BackendService "${backend.id}" does not enable Identity-Aware Proxy (\`iapEnabled: true\`).`,
            remediation: "Set `iapEnabled: true` on admin Load Balancer backends and grant `roles/run.invoker` to `gcp-sa-iap`.",
            docsUrl: ruleDocsUrl("GCP-IAP-001"),
            compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.5.15", "A.8.20"], cwe: ["CWE-306"] },
            span: backend.source,
          });
          continue;
        }

        if (!iapEnabled) continue;

        const targetEdge = graph.bindings.find(
          (b) => b.fromResourceId === backend.id && runById.has(b.toResourceId),
        );
        const targetRun = targetEdge ? runById.get(targetEdge.toResourceId) : undefined;
        if (!targetRun) continue;

        const issues: string[] = [];
        if (getBoolProp(targetRun.properties, "invokerIamDisabled") === true) {
          issues.push(`target Cloud Run service "${targetRun.id}" sets \`invokerIamDisabled: true\` (bypasses IAP IAM enforcement)`);
        }
        const hasIapInvoker = iamBindings.some((b) => {
          const kind = (getStringProp(b.properties, "kind") ?? "").toLowerCase();
          const role = (getStringProp(b.properties, "role") ?? "").toLowerCase();
          const member = (b.properties.member?.raw ?? getStringProp(b.properties, "member") ?? "").toLowerCase();
          return (
            kind === "run.service" &&
            role === "roles/run.invoker" &&
            member.includes("gcp-sa-iap") &&
            b.id.toLowerCase().includes(targetRun.id.toLowerCase())
          );
        });
        if (!hasIapInvoker) {
          issues.push(`missing \`roles/run.invoker\` IAM grant for \`gcp-sa-iap\` on "${targetRun.id}"`);
        }

        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-IAP-001",
          title: "GCP admin backend missing Identity-Aware Proxy (IAP) or IAP Cloud Run wiring misconfigured",
          severity: "high",
          provider: "gcp",
          resourceId: targetRun.id,
          message: `IAP wiring gap for "${backend.id}" -> "${targetRun.id}": ${issues.join("; ")}.`,
          remediation:
            "Set `invokerIamDisabled: false` on IAP-fronted Cloud Run services and grant `roles/run.invoker` to `service-<projectNumber>@gcp-sa-iap.iam.gserviceaccount.com`.",
          docsUrl: ruleDocsUrl("GCP-IAP-001"),
          compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.5.15", "A.8.20"], cwe: ["CWE-306"] },
          span: targetRun.source,
        });
      }
      return findings;
    },
  }),
];
