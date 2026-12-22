import {
  defineRule,
  ruleDocsUrl,
  type Finding,
  type SecurityRule,
} from "@alchesec/core/rule";
import {
  buildSetPropertiesFix,
  getBoolProp,
  getNumberProp,
  getObjectProp,
  getStringProp,
  isProdContext,
} from "../helpers.ts";

const SENSITIVE_PORTS = new Set([22, 3389, 5432, 3306, 6379, 27017, 9200]);

export const AWS_RULES: SecurityRule[] = [
  defineRule({
    id: "AWS-S3-001",
    title: "AWS S3 Bucket missing Block Public Access configuration",
    description:
      "S3 buckets should enable all four Block Public Access settings to prevent accidental public object exposure.",
    severity: "critical",
    provider: "aws",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cis: ["CIS-AWS-2.1.5"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:s3:bucket") continue;
        const bpa = getObjectProp(res.properties, "publicAccessBlock", "blockPublicAccess");
        const directBlock = getBoolProp(res.properties, "blockPublicAccess", "blockPublicAcls");
        const fullyBlocked =
          directBlock === true ||
          (bpa !== undefined &&
            getBoolProp(bpa, "blockPublicAcls") === true &&
            getBoolProp(bpa, "blockPublicPolicy") === true &&
            getBoolProp(bpa, "ignorePublicAcls") === true &&
            getBoolProp(bpa, "restrictPublicBuckets") === true);
        if (fullyBlocked) continue;

        findings.push({
          ruleId: "AWS-S3-001",
          title: "AWS S3 Bucket missing Block Public Access configuration",
          severity: "critical",
          provider: "aws",
          resourceId: res.id,
          message: `S3 Bucket "${res.id}" does not enable full Public Access Block settings.`,
          remediation:
            "Set `publicAccessBlock: { blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true }`.",
          docsUrl: ruleDocsUrl("AWS-S3-001"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.5.15"], cis: ["CIS-AWS-2.1.5"], cwe: ["CWE-284"] },
          span: res.source,
          fix: buildSetPropertiesFix(res, graph, "Enable full S3 publicAccessBlock", {
            publicAccessBlock: {
              blockPublicAcls: "true",
              blockPublicPolicy: "true",
              ignorePublicAcls: "true",
              restrictPublicBuckets: "true",
            },
          }),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-S3-002",
    title: "AWS S3 Bucket missing server-side encryption",
    description: "S3 buckets should declare SSE-KMS or AES256 server-side encryption.",
    severity: "high",
    provider: "aws",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-311"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:s3:bucket") continue;
        const hasEnc = Boolean(res.properties.encryption || res.properties.serverSideEncryption || res.properties.kmsKeyId);
        if (hasEnc) continue;

        findings.push({
          ruleId: "AWS-S3-002",
          title: "AWS S3 Bucket missing server-side encryption",
          severity: "high",
          provider: "aws",
          resourceId: res.id,
          message: `S3 Bucket "${res.id}" does not configure explicit server-side encryption.`,
          remediation: 'Configure `encryption: { sseAlgorithm: "aws:kms" }` (or `"AES256"`; Alchemy v1: `algorithm`).',
          docsUrl: ruleDocsUrl("AWS-S3-002"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-311"] },
          span: res.source,
          fix: buildSetPropertiesFix(
            res,
            graph,
            "Enable AES256 server-side encryption",
            res.alchemyVersion === "v2"
              ? { encryption: { sseAlgorithm: '"AES256"' } }
              : { encryption: { algorithm: '"AES256"' } },
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-S3-003",
    title: "AWS S3 Bucket missing versioning or TLS-only enforcement",
    description: "Production S3 buckets should enable object versioning and require HTTPS (enforceSSL).",
    severity: "medium",
    provider: "aws",
    compliance: { soc2: ["CC6.7", "A1.2"], iso27001: ["A.8.13", "A.8.24"], cwe: ["CWE-319"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:s3:bucket") continue;
        if (!isProdContext(res, graph, config)) continue;
        const versioning =
          getBoolProp(res.properties, "versioning", "versioned") === true ||
          getStringProp(res.properties, "versioning")?.toLowerCase() === "enabled" ||
          getStringProp(getObjectProp(res.properties, "versioning") ?? {}, "status")?.toLowerCase() === "enabled";
        const enforceSsl = getBoolProp(res.properties, "enforceSSL", "enforceTls");
        if (versioning && enforceSsl !== false) continue;

        findings.push({
          ruleId: "AWS-S3-003",
          title: "AWS S3 Bucket missing versioning or TLS-only enforcement",
          severity: "medium",
          provider: "aws",
          resourceId: res.id,
          message: `S3 Bucket "${res.id}" is missing versioning or enforces insecure HTTP transport.`,
          remediation: 'Set `versioning: "Enabled"` (Alchemy v1: `versioning: true`) and require HTTPS on production S3 buckets.',
          docsUrl: ruleDocsUrl("AWS-S3-003"),
          compliance: { soc2: ["CC6.7", "A1.2"], iso27001: ["A.8.13", "A.8.24"], cwe: ["CWE-319"] },
          span: res.source,
          // Alchemy v2 has no TLS-only prop on Bucket, so there `enforceSSL: false` needs a bucket policy instead.
          fix: buildSetPropertiesFix(
            res,
            graph,
            "Enable versioning",
            res.alchemyVersion === "v2"
              ? { versioning: '"Enabled"' }
              : { versioning: "true", enforceSSL: "true" },
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-IAM-001",
    title: "AWS IAM Policy grants wildcard action or wildcard resource",
    description:
      "Wildcard IAM permissions (* action or * resource with Allow) violate least privilege.",
    severity: "critical",
    provider: "aws",
    compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:iam:policy" && res.resourceType !== "aws:iam:role") continue;
        const raw = res.properties.policy?.raw ?? res.properties.statements?.raw ?? res.properties.inlinePolicies?.raw ?? "";
        if (!raw) continue;
        const hasWildcardAction = /Action["']?\s*:\s*(?:["'](?:\*|[a-z0-9-]+:\*)["']|\[\s*["'](?:\*|[a-z0-9-]+:\*)["'])/i.test(raw);
        const hasWildcardResource = /Resource["']?\s*:\s*(?:["']\*["']|\[\s*["']\*["'])/i.test(raw);
        if (!hasWildcardAction && !hasWildcardResource) continue;

        findings.push({
          ruleId: "AWS-IAM-001",
          title: "AWS IAM Policy grants wildcard action or wildcard resource",
          severity: "critical",
          provider: "aws",
          resourceId: res.id,
          message: `IAM resource "${res.id}" contains wildcard ${hasWildcardAction ? "Action" : "Resource"} statements.`,
          remediation:
            "Prefer Alchemy's compile-time typed resource bindings or scope IAM actions and resource ARNs explicitly.",
          docsUrl: ruleDocsUrl("AWS-IAM-001"),
          compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-IAM-002",
    title: "AWS IAM Role trust policy allows wildcard principal",
    description:
      "An IAM trust policy with Principal '*' permits any AWS account or caller to assume the role.",
    severity: "critical",
    provider: "aws",
    compliance: { soc2: ["CC6.2"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:iam:role") continue;
        const trustRaw = res.properties.assumeRolePolicy?.raw ?? res.properties.trustPolicy?.raw ?? "";
        if (!trustRaw) continue;
        if (!/Principal["']?\s*:\s*(?:["']\*["']|\{\s*AWS\s*:\s*["']\*["']\s*\})/i.test(trustRaw)) {
          continue;
        }

        findings.push({
          ruleId: "AWS-IAM-002",
          title: "AWS IAM Role trust policy allows wildcard principal",
          severity: "critical",
          provider: "aws",
          resourceId: res.id,
          message: `IAM Role "${res.id}" trusts wildcard Principal "*".`,
          remediation: "Restrict the trust policy Principal to explicit AWS service principals or account ARNs with an `ExternalId` condition.",
          docsUrl: ruleDocsUrl("AWS-IAM-002"),
          compliance: { soc2: ["CC6.2"], iso27001: ["A.5.15"], cwe: ["CWE-284"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-LAM-001",
    title: "AWS Lambda Function URL exposed without IAM authentication",
    description:
      'Lambda Function URLs with authType: "NONE" are publicly invocable on the internet.',
    severity: "high",
    provider: "aws",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-306"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:lambda:function") continue;
        const urlObj = getObjectProp(res.properties, "url", "functionUrl");
        const authType =
          getStringProp(res.properties, "authType") ??
          (urlObj ? getStringProp(urlObj, "authType", "auth") : undefined);
        if (authType?.toUpperCase() !== "NONE") continue;

        findings.push({
          ruleId: "AWS-LAM-001",
          title: "AWS Lambda Function URL exposed without IAM authentication",
          severity: "high",
          provider: "aws",
          resourceId: res.id,
          message: `Lambda "${res.id}" exposes a Function URL with \`authType: "NONE"\`.`,
          remediation: 'Use `authType: "AWS_IAM"` or front the Lambda behind API Gateway / CloudFront WAF with explicit authentication.',
          docsUrl: ruleDocsUrl("AWS-LAM-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-306"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-LAM-002",
    title: "Production AWS Lambda missing tracing or log retention",
    description:
      "Production Lambdas should enable X-Ray tracing or bounded CloudWatch log retention for observability and incident response.",
    severity: "low",
    provider: "aws",
    compliance: { soc2: ["CC7.2", "A1.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:lambda:function") continue;
        if (!isProdContext(res, graph, config)) continue;
        const hasObservability = Boolean(
          res.properties.tracing ||
            res.properties.tracingConfig ||
            res.properties.logRetentionDays ||
            res.properties.logging ||
            res.properties.deadLetterQueue,
        );
        if (hasObservability) continue;

        findings.push({
          ruleId: "AWS-LAM-002",
          title: "Production AWS Lambda missing tracing or log retention",
          severity: "low",
          provider: "aws",
          resourceId: res.id,
          message: `Production Lambda "${res.id}" does not configure tracing, log retention, or a dead-letter queue.`,
          remediation: 'Set `tracing: "Active"` and `logging: { retention: "90 days" }` for production auditability.',
          docsUrl: ruleDocsUrl("AWS-LAM-002"),
          compliance: { soc2: ["CC7.2", "A1.2"], iso27001: ["A.8.15"], cwe: ["CWE-778"] },
          span: res.source,
          fix: buildSetPropertiesFix(
            res,
            graph,
            "Enable X-Ray tracing and 90-day log retention",
            res.alchemyVersion === "v2"
              ? { tracing: '"Active"', logging: { retention: '"90 days"' } }
              : { tracing: '"Active"', logRetentionDays: "90" },
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-DDB-001",
    title: "AWS DynamoDB Table missing Point-in-Time Recovery (PITR)",
    description:
      "DynamoDB tables in production should enable Point-in-Time Recovery to recover from accidental writes or ransomware.",
    severity: "high",
    provider: "aws",
    compliance: { soc2: ["A1.2", "CC6.1"], iso27001: ["A.8.13", "A.8.24"], cwe: ["CWE-404"] },
    evaluate(graph, config) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:dynamodb:table") continue;
        if (!isProdContext(res, graph, config)) continue;
        const pitr =
          getBoolProp(res.properties, "pointInTimeRecovery", "pitr") ??
          getBoolProp(
            getObjectProp(res.properties, "pointInTimeRecoverySpecification") ?? {},
            "pointInTimeRecoveryEnabled",
          );
        if (pitr === true) continue;

        findings.push({
          ruleId: "AWS-DDB-001",
          title: "AWS DynamoDB Table missing Point-in-Time Recovery (PITR)",
          severity: "high",
          provider: "aws",
          resourceId: res.id,
          message: `DynamoDB Table "${res.id}" does not enable Point-in-Time Recovery.`,
          remediation: "Set `pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true }` (and KMS encryption where required).",
          docsUrl: ruleDocsUrl("AWS-DDB-001"),
          compliance: { soc2: ["A1.2", "CC6.1"], iso27001: ["A.8.13", "A.8.24"], cwe: ["CWE-404"] },
          span: res.source,
          fix: buildSetPropertiesFix(
            res,
            graph,
            "Enable Point-in-Time Recovery",
            res.alchemyVersion === "v2"
              ? { pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: "true" } }
              : { pointInTimeRecovery: "true" },
          ),
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-VPC-001",
    title: "AWS Security Group allows 0.0.0.0/0 or ::/0 ingress on sensitive port",
    description:
      "Opening SSH, RDP, or database ports (22, 3389, 5432, 3306, 6379) to the entire internet exposes critical infrastructure.",
    severity: "critical",
    provider: "aws",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-284"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:vpc:security-group") continue;
        const ingress = res.properties.ingress;
        if (ingress?.kind !== "array" || !ingress.items) continue;

        for (const rule of ingress.items) {
          if (rule.kind !== "object" || !rule.properties) continue;
          const cidrRaw = rule.properties.cidrBlocks?.raw ?? rule.properties.cidr?.raw ?? "";
          if (!/0\.0\.0\.0\/0|::\/0/.test(cidrRaw)) continue;

          const fromPort = getNumberProp(rule.properties, "fromPort", "port") ?? 0;
          const toPort = getNumberProp(rule.properties, "toPort", "port") ?? fromPort;
          const hitsSensitive = [...SENSITIVE_PORTS].some((p) => p >= fromPort && p <= toPort);
          if (!hitsSensitive) continue;

          findings.push({
            ruleId: "AWS-VPC-001",
            title: "AWS Security Group allows 0.0.0.0/0 or ::/0 ingress on sensitive port",
            severity: "critical",
            provider: "aws",
            resourceId: res.id,
            message: `Security Group "${res.id}" opens port range ${fromPort}-${toPort} to 0.0.0.0/0 or ::/0.`,
            remediation: "Restrict ingress to private VPC CIDRs, security group references, or AWS SSM Session Manager.",
            docsUrl: ruleDocsUrl("AWS-VPC-001"),
            compliance: { soc2: ["CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-284"] },
            span: rule.span ?? res.source,
          });
        }
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-RDS-001",
    title: "AWS RDS instance publicly accessible, unencrypted, or lacking backups",
    description:
      "Production RDS databases must disable public accessibility, enable storage encryption, and retain automated backups.",
    severity: "critical",
    provider: "aws",
    compliance: { soc2: ["CC6.1", "A1.2"], iso27001: ["A.8.13", "A.8.24"], cwe: ["CWE-311"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:rds:instance") continue;
        const issues: string[] = [];
        if (getBoolProp(res.properties, "publiclyAccessible") === true) {
          issues.push("publiclyAccessible is true");
        }
        if (getBoolProp(res.properties, "storageEncrypted", "encrypted") !== true) {
          issues.push("storageEncrypted is not true");
        }
        const retention = getNumberProp(res.properties, "backupRetentionPeriod");
        if (retention !== undefined && retention < 7) {
          issues.push(`backupRetentionPeriod (${retention}) is below 7 days`);
        }
        if (issues.length === 0) continue;

        findings.push({
          ruleId: "AWS-RDS-001",
          title: "AWS RDS instance publicly accessible, unencrypted, or lacking backups",
          severity: "critical",
          provider: "aws",
          resourceId: res.id,
          message: `RDS instance "${res.id}" has hardening gaps: ${issues.join("; ")}.`,
          remediation: "Set `publiclyAccessible: false`, `storageEncrypted: true`, and `backupRetentionPeriod: 7` (or higher).",
          docsUrl: ruleDocsUrl("AWS-RDS-001"),
          compliance: { soc2: ["CC6.1", "A1.2"], iso27001: ["A.8.13", "A.8.24"], cwe: ["CWE-311"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-SQS-001",
    title: "AWS SQS Queue or SNS Topic missing encryption at rest",
    description: "Queues and topics carrying application messages should enable SSE-SQS or KMS encryption.",
    severity: "medium",
    provider: "aws",
    compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-311"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:sqs:queue" && res.resourceType !== "aws:sns:topic") continue;
        const hasEnc = Boolean(
          res.properties.kmsMasterKeyId ||
            res.properties.kmsKeyId ||
            getBoolProp(res.properties, "sqsManagedSseEnabled", "encrypted") === true,
        );
        if (hasEnc) continue;

        findings.push({
          ruleId: "AWS-SQS-001",
          title: "AWS SQS Queue or SNS Topic missing encryption at rest",
          severity: "medium",
          provider: "aws",
          resourceId: res.id,
          message: `Messaging resource "${res.id}" (${res.resourceType}) has no encryption at rest configured.`,
          remediation: "Enable `sqsManagedSseEnabled: true` or specify a `kmsMasterKeyId`.",
          docsUrl: ruleDocsUrl("AWS-SQS-001"),
          compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-311"] },
          span: res.source,
          fix:
            res.resourceType === "aws:sqs:queue"
              ? buildSetPropertiesFix(res, graph, "Enable sqsManagedSseEnabled: true", {
                  sqsManagedSseEnabled: "true",
                })
              : undefined,
        });
      }
      return findings;
    },
  }),

  defineRule({
    id: "AWS-ECS-001",
    title: "AWS ECS container runs privileged or without read-only root filesystem",
    description:
      "Privileged ECS containers or writable root filesystems significantly expand container escape blast radius.",
    severity: "high",
    provider: "aws",
    compliance: { soc2: ["CC6.6"], iso27001: ["A.8.9"], cwe: ["CWE-250"] },
    evaluate(graph) {
      const findings: Finding[] = [];
      for (const res of graph.resources) {
        if (res.resourceType !== "aws:ecs:service" && res.resourceType !== "aws:ecs:task-definition") {
          continue;
        }
        const privileged = getBoolProp(res.properties, "privileged") === true;
        const raw = res.properties.containerDefinitions?.raw ?? "";
        const nestedPriv = /privileged\s*:\s*true/i.test(raw);
        const readonlyFalse =
          getBoolProp(res.properties, "readonlyRootFilesystem") === false ||
          /readonlyRootFilesystem\s*:\s*false/i.test(raw);

        if (!privileged && !nestedPriv && !readonlyFalse) continue;

        findings.push({
          ruleId: "AWS-ECS-001",
          title: "AWS ECS container runs privileged or without read-only root filesystem",
          severity: "high",
          provider: "aws",
          resourceId: res.id,
          message: `ECS resource "${res.id}" runs privileged or disables read-only root filesystem.`,
          remediation: "Set `privileged: false`, `readonlyRootFilesystem: true`, and run as a non-root user.",
          docsUrl: ruleDocsUrl("AWS-ECS-001"),
          compliance: { soc2: ["CC6.6"], iso27001: ["A.8.9"], cwe: ["CWE-250"] },
          span: res.source,
        });
      }
      return findings;
    },
  }),
];
