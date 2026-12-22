import {
  defineRule,
  ruleDocsUrl,
  type AlchemyGraph,
  type Finding,
  type ResourceNode,
  type SecurityRule,
} from "@alchesec/core/browser";
import {
  buildSetPropertiesFix,
  getBoolProp,
  getNumberProp,
  getObjectProp,
  getStringProp,
  isProdContext,
} from "../helpers.ts";

function isCdnBackedBucket(res: ResourceNode, graph: AlchemyGraph): boolean {
  const bNorm = res.id.toLowerCase().replace(/^bucket/, "").replace(/[^a-z0-9]/g, "");
  const bName = (getStringProp(res.properties, "bucketName", "name") ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
  return graph.resources.some((r) => {
    if (r.resourceType !== "gcp:compute:backend-bucket") return false;
    const raw = JSON.stringify(r.properties).toLowerCase().replace(/[^a-z0-9]/g, "");
    const rId = r.id.toLowerCase().replace(/[^a-z0-9]/g, "");
    return (
      (bNorm.length > 0 && (rId.includes(bNorm) || raw.includes(bNorm))) ||
      (bName.length > 0 && raw.includes(bName))
    );
  });
}

export const GCP_RULES: SecurityRule[] = [
  defineRule({
    id: "GCP-IAM-001",
    title: "GCP IAM binding grants public access (allUsers / allAuthenticatedUsers)",
    description:
      "Granting IAM roles to allUsers or allAuthenticatedUsers exposes GCP resources to anyone on the internet.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      const cdnBuckets = new Set(
        graph.resources
          .filter((r) => r.resourceType === "gcp:gcs:bucket" && isCdnBackedBucket(r, graph))
          .map((r) => r.id.toLowerCase()),
      );

      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:iam:binding") continue;
        const memberRaw =
          res.properties.member?.raw ||
          (typeof res.properties.member?.value === "string" ? res.properties.member.value : "") ||
          res.properties.members?.raw ||
          "";
        if (!/\ballUsers\b|\ballAuthenticatedUsers\b/.test(memberRaw)) continue;

        // Intentional CDN public-read buckets with legacyObjectReader (read object only, no listing)
        const role = (getStringProp(res.properties, "role") ?? "").toLowerCase();
        const kind = (getStringProp(res.properties, "kind") ?? "").toLowerCase();
        if (kind === "storage.bucket" && role === "roles/storage.legacyobjectreader") {
          const matchesCdnBucket = [...cdnBuckets].some((bId) =>
            res.id.toLowerCase().startsWith(bId),
          );
          if (matchesCdnBucket) continue;
        }

        findings.push({
          ruleId: "GCP-IAM-001",
          title: "GCP IAM binding grants public access (allUsers / allAuthenticatedUsers)",
          severity: "critical",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP IAM binding "${res.id}" grants permissions (${role || "role"}) to \`allUsers\` or \`allAuthenticatedUsers\`.`,
          remediation:
            "Replace public IAM principals with specific service accounts, Google Groups, or Workload Identity pools (or scope CDN static assets to `roles/storage.legacyObjectReader` behind Cloud CDN).",
          docsUrl: ruleDocsUrl("GCP-IAM-001"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-IAM-002",
    title: "GCP IAM binding assigns primitive role (roles/owner or roles/editor)",
    description:
      "Primitive roles grant thousands of permissions across all GCP services and violate least privilege.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:iam:binding") continue;
        const role = getStringProp(res.properties, "role") ?? "";
        if (role !== "roles/owner" && role !== "roles/editor") continue;

        findings.push({
          ruleId: "GCP-IAM-002",
          title: "GCP IAM binding assigns primitive role (roles/owner or roles/editor)",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP IAM binding "${res.id}" assigns primitive role "${role}".`,
          remediation:
            "Use predefined least-privilege roles (e.g., `roles/storage.objectViewer`, `roles/datastore.user`) or custom IAM roles.",
          docsUrl: ruleDocsUrl("GCP-IAM-002"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
          span: res.properties.role?.span ?? res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-GCS-001",
    title: "GCP Cloud Storage Bucket missing Uniform Bucket-Level Access or Public Access Prevention",
    description:
      "Cloud Storage buckets should enforce uniformBucketLevelAccess and publicAccessPrevention to prevent legacy ACL leaks.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:gcs:bucket") continue;
        const ubla = getBoolProp(res.properties, "uniformBucketLevelAccess");
        const pap = getStringProp(res.properties, "publicAccessPrevention")?.toLowerCase();
        const isIntentionalPublicCdn =
          pap === "inherited" && (isCdnBackedBucket(res, graph) || Boolean(res.properties.website));
        if (ubla === true && (pap === "enforced" || isIntentionalPublicCdn)) continue;

        findings.push({
          ruleId: "GCP-GCS-001",
          title: "GCP Cloud Storage Bucket missing Uniform Bucket-Level Access or Public Access Prevention",
          severity: "critical",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Storage Bucket "${res.id}" does not enable both \`uniformBucketLevelAccess: true\` and \`publicAccessPrevention: "enforced"\`.`,
          remediation: 'Add `uniformBucketLevelAccess: true, publicAccessPrevention: "enforced"`.',
          docsUrl: ruleDocsUrl("GCP-GCS-001"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
          span: res.source,
          // Alchemy v2 has no `publicAccessPrevention` prop on Bucket; only the access-level half is fixable there.
          fix: buildSetPropertiesFix(
            res,
            graph,
            "Enforce bucket-level access controls",
            res.alchemyVersion === "v2"
              ? { uniformBucketLevelAccess: "true" }
              : { uniformBucketLevelAccess: "true", publicAccessPrevention: '"enforced"' },
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-GCS-002",
    title: "Production GCP Cloud Storage Bucket missing object versioning",
    description:
      "Production buckets should enable object versioning or a retention policy to guard against accidental overwrite or deletion.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["A1.2", "CC6.1"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:gcs:bucket") continue;
        if (!isProdContext(res, graph, config)) continue;

        const versioning =
          getBoolProp(res.properties, "versioning") === true ||
          Boolean(res.properties.retentionPolicy);
        if (versioning) continue;

        // Intentionally ephemeral buckets (short TTL via `deleteAfterDays`)
        const deleteAfterDays = getNumberProp(res.properties, "deleteAfterDays");
        if (deleteAfterDays !== undefined && deleteAfterDays <= 14) continue;

        // Public CDN/static buckets protected by GCS soft-delete retention
        const softDelete = getNumberProp(res.properties, "softDeleteRetentionSeconds");
        if (softDelete !== undefined && softDelete > 0 && isCdnBackedBucket(res, graph)) {
          continue;
        }

        findings.push({
          ruleId: "GCP-GCS-002",
          title: "Production GCP Cloud Storage Bucket missing object versioning",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud Storage Bucket "${res.id}" does not enable object versioning or a retention policy.`,
          remediation: "Set `versioning: true` (or configure `retentionPolicy`) on production buckets.",
          docsUrl: ruleDocsUrl("GCP-GCS-002"),
          compliance: { soc2: ["A1.2", "CC6.1"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
          span: res.source,
          fix: buildSetPropertiesFix(res, graph, "Enable versioning: true", { versioning: "true" }),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-FN-001",
    title: "GCP Cloud Function / Cloud Run allows unauthenticated invocation",
    description:
      "Exposing Cloud Functions or Cloud Run services with allowUnauthenticated or invokerIamDisabled bypasses GCP IAM invocation controls.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-306"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      const wafProtectedServices = new Set(
        graph.bindings
          .filter((b) => b.bindingSymbol?.startsWith("backend-service"))
          .map((b) => b.toResourceId),
      );

      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:function" && res.resourceType !== "gcp:cloudrun:service") {
          continue;
        }
        const allowUnauth = getBoolProp(
          res.properties,
          "allowUnauthenticated",
          "invokerIamDisabled",
          "public",
        );
        if (allowUnauth !== true) continue;
        if (res.handlerSignals?.hasAuthGuard) continue;

        // If fronted by a Load Balancer / Cloud Armor WAF with internal-LB-only ingress and defaultUriDisabled,
        // the public SaaS/API service intentionally terminates traffic through the ALB/WAF.
        const ingress = getStringProp(res.properties, "ingress");
        const defaultUriDisabled = getBoolProp(res.properties, "defaultUriDisabled");
        if (
          wafProtectedServices.has(res.id) &&
          ingress === "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" &&
          defaultUriDisabled === true
        ) {
          continue;
        }

        findings.push({
          ruleId: "GCP-FN-001",
          title: "GCP Cloud Function / Cloud Run allows unauthenticated invocation",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP compute resource "${res.id}" enables unauthenticated invocation (\`allowUnauthenticated\` / \`invokerIamDisabled\`) with no detected auth guard or ALB/WAF perimeter.`,
          remediation:
            "Set `allowUnauthenticated: false` / `invokerIamDisabled: false` and invoke via IAM/OIDC or IAP, or restrict `ingress: \"INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER\"` with `defaultUriDisabled: true` behind Cloud Armor WAF.",
          docsUrl: ruleDocsUrl("GCP-FN-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-306"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-FN-002",
    title: "GCP Cloud Function / Cloud Run uses default Compute Engine service account",
    description:
      "Default Compute Engine service accounts carry broad Editor privileges; every service should run under a dedicated least-privilege service account.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (
          res.resourceType !== "gcp:function" &&
          res.resourceType !== "gcp:cloudrun:service" &&
          res.resourceType !== "gcp:cloudrun:job"
        ) {
          continue;
        }
        const tpl = getObjectProp(res.properties, "template");
        const saProp =
          tpl?.serviceAccount ??
          tpl?.serviceAccountEmail ??
          res.properties.serviceAccount ??
          res.properties.serviceAccountEmail;
        const saStr =
          saProp?.kind === "literal" && typeof saProp.value === "string"
            ? saProp.value
            : saProp?.kind === "reference" && typeof saProp.value === "string"
              ? saProp.value
              : saProp?.raw;
        const isMissingOrDefault = !saStr || /developer\.gserviceaccount\.com$/i.test(saStr);
        if (!isMissingOrDefault) continue;

        findings.push({
          ruleId: "GCP-FN-002",
          title: "GCP Cloud Function / Cloud Run uses default Compute Engine service account",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP workload "${res.id}" does not bind a dedicated least-privilege service account.`,
          remediation:
            "Create a dedicated IAM.ServiceAccount with minimal roles and pass it via `template.serviceAccount` (Run v2) or `serviceAccountEmail`.",
          docsUrl: ruleDocsUrl("GCP-FN-002"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-FS-001",
    title: "GCP Firestore Database missing Point-in-Time Recovery or delete protection",
    description:
      "Production Firestore databases should enable PITR and delete protection to prevent irreversible data loss.",
    severity: "high",
    provider: "gcp",
    compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:firestore:database") continue;
        if (!isProdContext(res, graph, config)) continue;
        const pitr =
          getBoolProp(res.properties, "pointInTimeRecovery", "pitr") ??
          getStringProp(res.properties, "pointInTimeRecoveryEnablement") === "POINT_IN_TIME_RECOVERY_ENABLED";
        const delProt =
          getBoolProp(res.properties, "deleteProtection", "deletionProtection") ??
          getStringProp(res.properties, "deleteProtectionState") === "DELETE_PROTECTION_ENABLED";
        if (pitr === true && delProt === true) continue;

        findings.push({
          ruleId: "GCP-FS-001",
          title: "GCP Firestore Database missing Point-in-Time Recovery or delete protection",
          severity: "high",
          provider: "gcp",
          resourceId: res.id,
          message: `Firestore Database "${res.id}" is missing Point-in-Time Recovery and/or delete protection.`,
          remediation:
            'Set `pointInTimeRecoveryEnablement: "POINT_IN_TIME_RECOVERY_ENABLED", deleteProtectionState: "DELETE_PROTECTION_ENABLED"` on production Firestore databases.',
          docsUrl: ruleDocsUrl("GCP-FS-001"),
          compliance: { soc2: ["A1.2"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
          span: res.source,
          fix: buildSetPropertiesFix(
            res,
            graph,
            "Enable PITR and delete protection",
            res.alchemyVersion === "v2"
              ? {
                  pointInTimeRecoveryEnablement: '"POINT_IN_TIME_RECOVERY_ENABLED"',
                  deleteProtectionState: '"DELETE_PROTECTION_ENABLED"',
                }
              : { pointInTimeRecovery: "true", deleteProtection: "true" },
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-SQL-001",
    title: "GCP Cloud SQL allows 0.0.0.0/0, public IP without SSL, or disables backups",
    description:
      "Cloud SQL instances must restrict authorized networks, require SSL/TLS connections (`sslMode: \"ENCRYPTED_ONLY\"` or `requireSsl: true`), and enable automated backups.",
    severity: "critical",
    provider: "gcp",
    compliance: { soc2: ["CC6.6", "CC6.7", "A1.2"], iso27001: ["A.8.20", "A.8.24"], cwe: ["CWE-319"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:sql:instance") continue;
        const rawAll = JSON.stringify(res.properties);
        const issues: string[] = [];

        if (/0\.0\.0\.0\/0/.test(rawAll)) {
          issues.push("authorizedNetworks includes 0.0.0.0/0");
        }

        const ipCfg = getObjectProp(res.properties, "ipConfiguration");
        const ipv4Enabled = ipCfg ? getBoolProp(ipCfg, "ipv4Enabled") : undefined;
        if (ipv4Enabled === true) {
          issues.push("public IPv4 (`ipConfiguration.ipv4Enabled: true`) is enabled");
        }

        const sslMode = ipCfg ? getStringProp(ipCfg, "sslMode")?.toUpperCase() : undefined;
        const hasEncryptedSslMode =
          sslMode === "ENCRYPTED_ONLY" ||
          sslMode === "TRUSTED_CLIENT_CERTIFICATE_REQUIRED";
        const hasLegacyRequireSsl =
          getBoolProp(res.properties, "requireSsl") === true ||
          (ipCfg ? getBoolProp(ipCfg, "requireSsl") === true : false) ||
          /"requireSsl":\{"kind":"literal","value":true/.test(rawAll);
        if (!hasEncryptedSslMode && !hasLegacyRequireSsl) {
          issues.push("TLS enforcement (`ipConfiguration.sslMode: \"ENCRYPTED_ONLY\"` or `requireSsl: true`) is not enabled");
        }

        const backupCfg = getObjectProp(res.properties, "backup", "backupConfiguration");
        const backupsDisabled =
          getBoolProp(res.properties, "backupsEnabled", "automatedBackups") === false ||
          (backupCfg ? getBoolProp(backupCfg, "enabled") === false : false);
        if (backupsDisabled) {
          issues.push("automated backups disabled");
        }

        if (issues.length === 0) continue;

        findings.push({
          ruleId: "GCP-SQL-001",
          title: "GCP Cloud SQL allows 0.0.0.0/0, public IP without SSL, or disables backups",
          severity: "critical",
          provider: "gcp",
          resourceId: res.id,
          message: `Cloud SQL instance "${res.id}" has hardening gaps: ${issues.join("; ")}.`,
          remediation:
            'Use Private IP (`ipConfiguration: { ipv4Enabled: false, sslMode: "ENCRYPTED_ONLY" }`), remove `0.0.0.0/0`, and enable automated backups with PITR.',
          docsUrl: ruleDocsUrl("GCP-SQL-001"),
          compliance: { soc2: ["CC6.6", "CC6.7", "A1.2"], iso27001: ["A.8.20", "A.8.24"], cwe: ["CWE-319"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-PS-001",
    title: "GCP Pub/Sub Subscription missing dead-letter policy",
    description:
      "Pub/Sub subscriptions without a dead-letter topic risk silent message loss or infinite retry loops.",
    severity: "medium",
    provider: "gcp",
    compliance: { soc2: ["A1.2"], iso27001: ["A.8.15"], cwe: ["CWE-755"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:pubsub:subscription") continue;
        if (res.properties.deadLetterPolicy || res.properties.deadLetterTopic) continue;

        findings.push({
          ruleId: "GCP-PS-001",
          title: "GCP Pub/Sub Subscription missing dead-letter policy",
          severity: "medium",
          provider: "gcp",
          resourceId: res.id,
          message: `Pub/Sub subscription "${res.id}" does not configure a \`deadLetterPolicy\`.`,
          remediation:
            "Attach a `deadLetterPolicy` with a bounded `maxDeliveryAttempts` and dead-letter topic.",
          docsUrl: ruleDocsUrl("GCP-PS-001"),
          compliance: { soc2: ["A1.2"], iso27001: ["A.8.15"], cwe: ["CWE-755"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "GCP-LOG-001",
    title: "Production GCP Project missing Data Access Audit Logs",
    description:
      "Production GCP projects should explicitly enable Data Access audit logs (ADMIN_READ, DATA_READ, DATA_WRITE) with no exempted members for sensitive services.",
    severity: "low",
    provider: "gcp",
    compliance: { soc2: ["CC7.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      const auditRes = graph.resources.find((r) => r.resourceType === "gcp:iam:audit-configs");

      if (auditRes) {
        const rawConfigs = JSON.stringify(auditRes.properties);
        const hasExempted = /"exemptedMembers":\{"kind":"array","items":\[\{/.test(rawConfigs);
        const hasAllLogTypes =
          rawConfigs.includes("ADMIN_READ") &&
          rawConfigs.includes("DATA_READ") &&
          rawConfigs.includes("DATA_WRITE");
        if (hasExempted || !hasAllLogTypes) {
          findings.push({
            ruleId: "GCP-LOG-001",
            title: "Production GCP Project missing Data Access Audit Logs",
            severity: "low",
            provider: "gcp",
            resourceId: auditRes.id,
            message: `Audit config "${auditRes.id}" ${hasExempted ? "contains `exemptedMembers`" : "does not enable ADMIN_READ, DATA_READ, and DATA_WRITE"}.`,
            remediation:
              "Enable ADMIN_READ, DATA_READ, and DATA_WRITE with zero `exemptedMembers` for cloudsql, iam, secretmanager, and storage.",
            docsUrl: ruleDocsUrl("GCP-LOG-001"),
            compliance: { soc2: ["CC7.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
            span: auditRes.source,
          });
        }
        return findings;
      }

      for (const res of graph.resources) {
        if (res.resourceType !== "gcp:project") continue;
        if (!isProdContext(res, graph, config)) continue;
        const hasAudit =
          getBoolProp(res.properties, "auditLogs", "dataAccessAuditLogs") === true ||
          Boolean(res.properties.auditConfig);
        if (hasAudit) continue;

        findings.push({
          ruleId: "GCP-LOG-001",
          title: "Production GCP Project missing Data Access Audit Logs",
          severity: "low",
          provider: "gcp",
          resourceId: res.id,
          message: `GCP project "${res.id}" does not declare Data Access audit logging configuration.`,
          remediation:
            "Enable `auditConfig` / `dataAccessAuditLogs: true` for Admin Read, Data Read, and Data Write events.",
          docsUrl: ruleDocsUrl("GCP-LOG-001"),
          compliance: { soc2: ["CC7.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),
];
