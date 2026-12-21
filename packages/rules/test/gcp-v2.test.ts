import { describe, expect, test } from "bun:test";
import { analyzeAlchemySnippet } from "@alchesec/analyzer-ast";
import { evaluateRules, runFormalVerification } from "@alchesec/core";
import { ALL_RULES } from "@alchesec/rules";

describe("@alchemy.run/gcp v2 extractor & production GCP rules", () => {
  test("resolves object spreads, Effect.forEach loops, RemovalPolicy.protect, companion settings, and named remote state without false positives", () => {
    const code = `
import { Compute, IAM, Run, SQL, Storage, state } from "@alchemy.run/gcp";
import { RemovalPolicy, Stack } from "alchemy";
import { Effect } from "effect";

const POSTGRES = {
  ipConfiguration: { ipv4Enabled: false, sslMode: "ENCRYPTED_ONLY" },
  backup: { enabled: true, transactionLogRetentionDays: 7 },
} as const;

const POSTGRES_SETTINGS = {
  passwordPolicy: { enabled: true, minLength: 16 },
  retainBackupsOnDelete: true,
} as const;

const BUCKET_BASE = {
  uniformBucketLevelAccess: true,
  versioning: false,
} as const;

const BUCKETS = {
  evidence: { name: "org-evidence", versioning: true, publicAllowed: false },
  ephemeral: { name: "org-temp", deleteAfterDays: 1, publicAllowed: false },
} as const;

function settingsOf(spec: { publicAllowed: boolean; deleteAfterDays?: number }) {
  return {
    publicAccessPrevention: spec.publicAllowed ? "inherited" : "enforced",
    ...(spec.deleteAfterDays === undefined ? {} : { deleteAfterDays: spec.deleteAfterDays }),
  };
}

// Local helper named alchemy must NOT be misclassified as an Alchemy v1 Stack
async function alchemy(cmd: string) {
  return cmd;
}

export default Stack(
  "Platform",
  { state: state({ bucketName: "org-alchemy-state" }) },
  Effect.gen(function* () {
    const db = yield* SQL.Instance("Postgres", {
      ...POSTGRES,
      deletionProtectionEnabled: true,
    }).pipe(RemovalPolicy.protect());

    yield* SqlInstanceSettings("PostgresSettings", {
      instance: db.instanceName,
      ...POSTGRES_SETTINGS,
    });

    yield* Effect.forEach(Object.entries(BUCKETS), ([key, spec]) =>
      Effect.gen(function* () {
        yield* Storage.Bucket(\`Bucket\${pascal(key)}\`, {
          bucketName: spec.name,
          ...BUCKET_BASE,
          versioning: spec.versioning ?? BUCKET_BASE.versioning,
        }).pipe(RemovalPolicy.protect());
        yield* BucketSettings(\`Bucket\${pascal(key)}Settings\`, {
          ...settingsOf(spec),
        });
      }),
    );

    return { ok: true };
  }),
);
`;

    const graph = analyzeAlchemySnippet(code, "platform.ts");
    expect(graph.stacks.length).toBe(1);
    expect(graph.stacks[0]?.stateBackend).toBe("remote");

    const buckets = graph.resources.filter((r) => r.resourceType === "gcp:gcs:bucket");
    expect(buckets.length).toBe(2);
    expect(buckets.map((b) => b.id).sort()).toEqual(["BucketEphemeral", "BucketEvidence"]);

    const res = evaluateRules(graph, ALL_RULES, { stage: "prod" });
    const ruleIds = new Set(res.activeFindings.map((f) => f.ruleId));
    expect(ruleIds.has("GCP-SQL-001")).toBe(false);
    expect(ruleIds.has("GCP-SQL-002")).toBe(false);
    expect(ruleIds.has("GCP-SQL-003")).toBe(false);
    expect(ruleIds.has("GCP-GCS-001")).toBe(false);
    expect(ruleIds.has("GCP-GCS-002")).toBe(false);
    expect(ruleIds.has("ALC-RES-001")).toBe(false);
    expect(ruleIds.has("ALC-STATE-003")).toBe(false);
  });

  test("detects GCP-RUN-*, GCP-IAM-003..006, GCP-WIF-*, GCP-LB-*, GCP-WAF-*, GCP-CDN-001, GCP-NET-*, GCP-GCS-003, GCP-SCHED-001", () => {
    const code = `
import { CloudScheduler, Compute, IAM, Run, Storage } from "@alchemy.run/gcp";
import { Effect } from "effect";

export const stack = Effect.gen(function* () {
  const appSa = yield* IAM.ServiceAccount("AccountApp", { accountId: "app" });
  const provSa = yield* IAM.ServiceAccount("AccountProvisioner", { accountId: "provisioner" });
  const deploySa = yield* IAM.ServiceAccount("AccountInfraDeploy", { accountId: "infra-deploy" });
  yield* IAM.ServiceAccountKey("StaticKey", { serviceAccountId: appSa.name });

  yield* IAM.Member("ProjectAppSecrets", {
    kind: "project",
    role: "roles/secretmanager.secretAccessor",
    member: \`serviceAccount:\${accounts.app.email}\`,
  });
  yield* IAM.Member("ProjectProvAdmin", {
    kind: "project",
    role: "roles/iam.serviceAccountAdmin",
    member: \`serviceAccount:\${accounts.provisioner.email}\`,
  });
  yield* IAM.Member("AccountProvisionerTokenApp", {
    kind: "iam.serviceAccount",
    name: accounts.provisioner.name,
    role: "roles/iam.serviceAccountTokenCreator",
    member: \`serviceAccount:\${accounts.app.email}\`,
  });

  yield* CustomRole("InfraReaderRole", {
    roleId: "infraReader",
    title: "Infrastructure reader",
    permissions: ["compute.networks.get", "secretmanager.versions.access"],
  });

  yield* IAM.WorkloadIdentityProvider("GithubProvider", {
    oidc: { issuerUri: "https://token.actions.githubusercontent.com" },
  });
  yield* IAM.Member("BroadWifDeploy", {
    kind: "iam.serviceAccount",
    role: "roles/iam.workloadIdentityUser",
    member: "principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/github/attribute.repository/org/repo",
  });

  yield* Run.Service("ServiceApi", {
    ingress: "INGRESS_TRAFFIC_ALL",
    invokerIamDisabled: true,
    template: {
      serviceAccount: accounts.app.email,
      executionEnvironment: "EXECUTION_ENVIRONMENT_GEN1",
      containers: [{
        image: "gcr.io/org/api:latest",
        env: [{ name: "STRIPE_SECRET_KEY", value: "hardcoded_prod_secret_12345" }],
      }],
    },
  });
  yield* Run.Service("ServiceWeb", {
    ingress: "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
    template: { serviceAccount: accounts.app.email, containers: [{ image: "gcr.io/org/web@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] },
  });
  yield* Run.Service("ServiceAdmin", {
    ingress: "INGRESS_TRAFFIC_INTERNAL_ONLY",
    template: { serviceAccount: accounts.app.email, containers: [{ image: "gcr.io/org/admin@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] },
  });

  yield* Compute.SslPolicy("WeakSsl", { minTlsVersion: "TLS_1_0", profile: "MODERN" });
  yield* Compute.TargetHttpsProxy("HttpsProxy", { urlMap: "map" });
  yield* Compute.TargetHttpProxy("HttpProxy", { urlMap: "map" });
  yield* ServerlessBackendService("ApiBackend", { logSampleRate: 0 });
  yield* Compute.SecurityPolicy("BadWaf", {
    rules: [
      { priority: 1000, action: "throttle", preview: true },
      { priority: 1100, action: "deny(403)", match: { expr: { expression: "request.path.matches('^/v1/(foo|bar)$')" } } },
    ],
  });
  yield* Compute.BackendBucket("CdnBucket", { customResponseHeaders: [] });

  yield* Compute.Network("AutoVpc", { autoCreateSubnetworks: true });
  yield* Compute.Subnetwork("AirgapSubnet", {
    name: "sandbox-airgapped",
    privateIpGoogleAccess: true,
  });
  yield* Compute.Firewall("OpenSsh", {
    direction: "INGRESS",
    sourceRanges: ["0.0.0.0/0"],
    allowed: [{ protocol: "tcp", ports: ["22"] }],
  });
  yield* Compute.Firewall("UntrustedAllow", {
    direction: "EGRESS",
    priority: 500,
    targetTags: ["tier-untrusted"],
    destinationRanges: ["0.0.0.0/0"],
    allowed: [{ protocol: "tcp", ports: ["443"] }],
  });
  yield* Compute.Firewall("UntrustedDeny", {
    direction: "EGRESS",
    priority: 900,
    targetTags: ["tier-untrusted"],
    destinationRanges: ["10.0.0.0/8", "169.254.0.0/16"],
    denied: [{ protocol: "all" }],
    logConfig: { enable: false },
  });
  yield* Compute.Router("NatRouter", {
    nats: [{ name: "nat" }],
  });

  yield* Storage.Bucket("CorsBucket", {
    uniformBucketLevelAccess: true,
    publicAccessPrevention: "enforced",
    cors: [{ origin: ["*"], method: ["GET", "PUT"] }],
  });

  yield* CloudScheduler.Job("CronJob", {
    httpTarget: { uri: "http://internal.example.com/run" },
  });
});
`;

    const graph = analyzeAlchemySnippet(code, "gcp-bad.ts");
    const res = evaluateRules(graph, ALL_RULES, { stage: "prod" });
    const ruleIds = new Set(res.activeFindings.map((f) => f.ruleId));

    for (const expected of [
      "GCP-RUN-001",
      "GCP-RUN-002",
      "GCP-RUN-003",
      "GCP-RUN-004",
      "GCP-RUN-005",
      "GCP-IAM-003",
      "GCP-IAM-004",
      "GCP-IAM-005",
      "GCP-IAM-006",
      "GCP-WIF-001",
      "GCP-WIF-002",
      "GCP-LB-001",
      "GCP-LB-002",
      "GCP-LB-003",
      "GCP-WAF-001",
      "GCP-WAF-002",
      "GCP-CDN-001",
      "GCP-NET-001",
      "GCP-NET-002",
      "GCP-NET-003",
      "GCP-NET-004",
      "GCP-GCS-003",
      "GCP-SCHED-001",
      "ALC-SUPPLY-001",
    ]) {
      expect(ruleIds.has(expected)).toBe(true);
    }
  });

  test("TLA-ts verify formally proves multi-hop GCP deploy-identity takeover counterexample trace", async () => {
    const code = `
import { IAM, Run } from "@alchemy.run/gcp";
import { Effect } from "effect";

export const stack = Effect.gen(function* () {
  yield* IAM.ServiceAccount("AccountApp", { accountId: "app" });
  yield* IAM.ServiceAccount("AccountProvisioner", { accountId: "provisioner" });
  yield* IAM.ServiceAccount("AccountInfraDeploy", { accountId: "infra-deploy" });

  yield* Run.Service("ServiceApi", {
    ingress: "INGRESS_TRAFFIC_ALL",
    invokerIamDisabled: true,
    template: { serviceAccount: accounts.app.email, containers: [{ image: "gcr.io/org/api@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] },
  });

  yield* IAM.Member("AppToProvisioner", {
    kind: "iam.serviceAccount",
    name: accounts.provisioner.name,
    role: "roles/iam.serviceAccountTokenCreator",
    member: \`serviceAccount:\${accounts.app.email}\`,
  });

  yield* IAM.Member("ProvisionerProjectAdmin", {
    kind: "project",
    role: "roles/iam.serviceAccountAdmin",
    member: \`serviceAccount:\${accounts.provisioner.email}\`,
  });
});
`;

    const graph = analyzeAlchemySnippet(code, "takeover.ts");
    const report = await runFormalVerification(graph, { mode: "attack-path" });
    expect(report.tlaAvailable).toBe(true);
    const attack = report.models[0]!;
    expect(attack.status).toBe("violated");
    expect(attack.violatedInvariantName).toBe("noDeployIdentityTakeover");
    expect(attack.trace.length).toBe(5);
    expect(attack.trace.map((s) => s.action)).toEqual([
      undefined,
      "exploitPublicIngress_ServiceApi",
      "lateralMove_ServiceApi_to_AccountApp",
      "lateralMove_AccountApp_to_AccountProvisioner",
      "lateralMove_AccountProvisioner_to_AccountInfraDeploy",
    ]);
  });
});
