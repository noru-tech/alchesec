import { describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import {
  analyzeAlchemyProject,
  analyzeAlchemySnippet,
} from "@alchesec/analyzer-ast";
import { enrichGraphWithState } from "@alchesec/analyzer-state";
import {
  formatFormalVerificationMarkdown,
  formatFormalVerificationPretty,
  runFormalVerification,
  synthesizeFormalModels,
} from "@alchesec/core";
import { handleMcpRequestAsync } from "@alchesec/mcp";

const ROOT = resolve(import.meta.dir, "../../..");

describe("Formal verification (InfraGraph -> TLA-ts)", () => {
  test("detects attack-path and lifecycle violations on vulnerable Cloudflare v2 example", async () => {
    const graph = analyzeAlchemyProject(
      resolve(ROOT, "examples/vulnerable-cloudflare-v2"),
      { deep: true },
    );
    enrichGraphWithState(graph);

    const report = await runFormalVerification(graph);
    expect(report.tlaAvailable).toBe(true);
    expect(report.allProved).toBe(false);
    expect(report.totalViolations).toBe(2);

    const attack = report.models.find((m) => m.kind === "attack-path");
    expect(attack?.status).toBe("violated");
    expect(attack?.violatedInvariantName).toBe("noUnauthenticatedDataCompromise");
    expect(attack?.trace.length).toBeGreaterThanOrEqual(2);

    const lifecycle = report.models.find((m) => m.kind === "lifecycle");
    expect(lifecycle?.status).toBe("violated");
    expect(lifecycle?.trace.length).toBeGreaterThanOrEqual(2);

    const pretty = formatFormalVerificationPretty(report, { color: false });
    expect(pretty).toContain("VIOLATED");
    expect(pretty).toContain("alchesec verify");

    const md = formatFormalVerificationMarkdown(report);
    expect(md).toContain("Alchesec Formal Verification (TLA-ts)");
    expect(md).toContain("Counterexample trace");
  });

  test("finds 3-state multi-hop lateral movement trace from public Worker to private R2 bucket", async () => {
    const code = `
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const PrivateVault = Cloudflare.R2.Bucket("PrivateVault", {
  publicAccess: false,
  retain: true,
});

export default Alchemy.Stack(
  "lateral-move-demo",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Cloudflare.StateStore(),
  },
  Effect.gen(function* () {
    const api = yield* Cloudflare.Worker(
      "PublicApi",
      { domains: ["api.example.com"] },
      Effect.gen(function* () {
        const vault = yield* Cloudflare.R2.ReadWriteBucket(PrivateVault);
        return {
          fetch: Effect.gen(function* () {
            const obj = yield* vault.get("secret.json");
            return new Response(obj ? "ok" : "none");
          }),
        };
      }).pipe(Effect.provide(Cloudflare.R2.ReadWriteBucketBinding)),
    );
    return { url: api.url };
  }),
);
`;

    const graph = analyzeAlchemySnippet(code, "lateral.run.ts");
    const report = await runFormalVerification(graph, { mode: "attack-path" });
    expect(report.tlaAvailable).toBe(true);
    expect(report.totalViolations).toBe(1);

    const attack = report.models[0]!;
    expect(attack.status).toBe("violated");
    expect(attack.trace.length).toBe(3);
    expect(attack.trace[0]?.action).toBeUndefined();
    expect(attack.trace[1]?.action).toBe("exploitPublicIngress_PublicApi");
    expect(attack.trace[2]?.action).toBe("lateralMove_PublicApi_to_PrivateVault");
    expect(attack.trace[2]?.actionMeta?.toResourceId).toBe("PrivateVault");
  });

  test("proves concurrent local state corruption race even when stateful resources are retained", async () => {
    const code = `
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const PrimaryDb = Cloudflare.D1.Database("PrimaryDb", {
  retain: true,
});

export default Alchemy.Stack(
  "local-state-race",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    return { db: PrimaryDb };
  }),
);
`;

    const graph = analyzeAlchemySnippet(code, "race.run.ts");
    const report = await runFormalVerification(graph, { mode: "lifecycle" });
    const lifecycle = report.models[0]!;
    expect(lifecycle.status).toBe("violated");
    expect(lifecycle.violatedInvariantName).toBe("noConcurrentStateCorruption");
    expect(lifecycle.trace.length).toBe(3);
    expect(lifecycle.trace[1]?.action).toBe("startConcurrentDeploy");
    expect(lifecycle.trace[2]?.action).toBe("startConcurrentDeploy");
  });

  test("proves hardened production stack with zero invariant violations", async () => {
    const code = `
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";
import * as Config from "effect/Config";

export const Uploads = Cloudflare.R2.Bucket("Uploads", {
  publicAccess: false,
  retain: true,
});

export const PrimaryDb = Cloudflare.D1.Database("PrimaryDb", {
  retain: true,
});

export default Alchemy.Stack(
  "hardened-saas",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Cloudflare.StateStore(),
  },
  Effect.gen(function* () {
    const api = yield* Cloudflare.Worker(
      "AuthGateway",
      {
        domains: ["api.example.com"],
        env: {
          STRIPE_SECRET_KEY: Config.redacted("STRIPE_SECRET_KEY"),
        },
      },
      Effect.gen(function* () {
        const bucket = yield* Cloudflare.R2.ReadOnlyBucket(Uploads);
        return {
          fetch: Effect.gen(function* () {
            const session = yield* verifyJwt(request);
            const obj = yield* bucket.get(session.userId);
            return new Response(obj ? "ok" : "missing");
          }),
        };
      }).pipe(Effect.provide(Cloudflare.R2.ReadOnlyBucketBinding)),
    );
    return { url: api.url };
  }),
);
`;

    const graph = analyzeAlchemySnippet(code, "hardened.run.ts");
    const report = await runFormalVerification(graph);
    expect(report.tlaAvailable).toBe(true);
    expect(report.allProved).toBe(true);
    expect(report.totalViolations).toBe(0);
    expect(report.models.every((m) => m.status === "proved")).toBe(true);
  });

  test("synthesizes models without execution when execute=false and supports MCP verify_alchemy_stack", async () => {
    const graph = analyzeAlchemyProject(
      resolve(ROOT, "examples/vulnerable-cloudflare-v2"),
      { deep: false },
    );
    const models = synthesizeFormalModels(graph);
    expect(models.length).toBe(2);
    expect(models[0]?.tlaTsSource).toContain("export const noUnauthenticatedDataCompromise");
    expect(models[1]?.tlaTsSource).toContain("export const noConcurrentStateCorruption");

    const skipped = await runFormalVerification(graph, { execute: false });
    expect(skipped.tlaAvailable).toBe(false);
    expect(skipped.models.every((m) => m.status === "skipped-no-tla")).toBe(true);

    const mcpResp = await handleMcpRequestAsync({
      jsonrpc: "2.0",
      id: 42,
      method: "tools/call",
      params: {
        name: "verify_alchemy_stack",
        arguments: {
          path: resolve(ROOT, "examples/vulnerable-cloudflare-v2"),
          model: "attack-path",
          includeTlaSource: true,
        },
      },
    });
    const text = (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "";
    const parsed = JSON.parse(text) as {
      tlaAvailable: boolean;
      totalViolations: number;
      models: Array<{ status: string; tlaTsSource?: string }>;
    };
    expect(parsed.tlaAvailable).toBe(true);
    expect(parsed.totalViolations).toBe(1);
    expect(parsed.models[0]?.status).toBe("violated");
    expect(parsed.models[0]?.tlaTsSource).toContain("export const");
  });

  test("proves stateless public static-site stacks cleanly in 1 state without false positives", async () => {
    const code = `
import alchemy from "alchemy";
import { Assets, Worker, Zone, CustomDomain } from "alchemy/cloudflare";

const app = await alchemy("docs-site");
export const assets = await Assets("docs-assets", { path: ".output/public" });
export const worker = await Worker("docs-worker", {
  script: "export default { fetch(req, env) { return env.ASSETS.fetch(req); } }",
  url: true,
});
export const zone = await Zone("docs-zone", { name: "example.com" });
export const domain = await CustomDomain("docs-domain", { name: "example.com", workerName: worker.id });
await app.finalize();
`;

    const graph = analyzeAlchemySnippet(code, "docs-site.run.ts");
    const report = await runFormalVerification(graph);
    expect(report.tlaAvailable).toBe(true);
    expect(report.allProved).toBe(true);
    expect(report.totalViolations).toBe(0);

    const attack = report.models.find((m) => m.kind === "attack-path");
    expect(attack?.status).toBe("proved");
    expect(attack?.distinctStates).toBe(1);
    expect(Object.keys(attack?.model.invariants ?? {})).toContain("noProtectedAssetExposure");
  });

  test("honors authenticatedEntrypoints config while still catching unguarded siblings and post-auth IAM escalation", async () => {
    const code = `
import * as Alchemy from "alchemy";
import * as GCP from "@alchemy.run/gcp";
import * as Effect from "effect/Effect";

export default Alchemy.Stack(
  "gcp-app-auth-test",
  {
    stage: "production",
    providers: GCP.providers(),
    state: GCP.state({ bucketName: "demo-state" }),
  },
  Effect.gen(function* () {
    const appSa = yield* GCP.IAM.ServiceAccount("AccountApp", { accountId: "app" });
    const scannerSa = yield* GCP.IAM.ServiceAccount("AccountScanner", { accountId: "scanner" });
    const provSa = yield* GCP.IAM.ServiceAccount("AccountProvisioner", { accountId: "provisioner" });
    const deploySa = yield* GCP.IAM.ServiceAccount("AccountDeployer", { accountId: "deployer" });
    const dataBucket = yield* GCP.Storage.Bucket("BucketData", {
      name: "demo-data-bucket",
      uniformBucketLevelAccess: true,
    }).pipe(Alchemy.RemovalPolicy.protect());

    yield* GCP.Run.Service("ServiceApi", {
      ingress: "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
      invokerIamDisabled: true,
      template: { serviceAccount: accounts.app.email, containers: [{ image: "gcr.io/demo/api@sha256:aaa" }] },
    });
    yield* GCP.Run.Service("ServiceScanner", {
      ingress: "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
      invokerIamDisabled: true,
      template: { serviceAccount: accounts.scanner.email, containers: [{ image: "gcr.io/demo/scanner@sha256:bbb" }] },
    });

    yield* GCP.IAM.Member("AppBucketRead", {
      kind: "storage.bucket",
      name: "demo-data-bucket",
      role: "roles/storage.objectViewer",
      member: \`serviceAccount:\${accounts.app.email}\`,
    });
    yield* GCP.IAM.Member("ScannerBucketWrite", {
      kind: "storage.bucket",
      name: "demo-data-bucket",
      role: "roles/storage.objectCreator",
      member: \`serviceAccount:\${accounts.scanner.email}\`,
    });
    yield* GCP.IAM.Member("AppToProv", {
      kind: "iam.serviceAccount",
      name: accounts.provisioner.name,
      role: "roles/iam.serviceAccountTokenCreator",
      member: \`serviceAccount:\${accounts.app.email}\`,
    });
    yield* GCP.IAM.Member("ProvAdmin", {
      kind: "project",
      role: "roles/iam.serviceAccountAdmin",
      member: \`serviceAccount:\${accounts.provisioner.email}\`,
    });
    return { appSa, scannerSa, provSa, deploySa, dataBucket };
  }),
);
`;

    const graph = analyzeAlchemySnippet(code, "gcp-app-auth.run.ts");

    // 1. Declaring only ServiceApi authenticated must STILL catch unguarded ServiceScanner -> AccountScanner -> BucketData
    const partial = await runFormalVerification(graph, {
      stage: "production",
      authenticatedEntrypoints: [
        { resourceId: "ServiceApi", reason: "Clerk JWT + API key auth in apps/api" },
      ],
    });
    const partialAttack = partial.models.find((m) => m.kind === "attack-path");
    expect(partialAttack?.status).toBe("violated");
    expect(partialAttack?.trace[1]?.action).toBe("exploitPublicIngress_ServiceScanner");

    // 2. Stage-scoped entry (staging only) must NOT apply when verifying production
    const wrongStage = await runFormalVerification(graph, {
      mode: "attack-path",
      stage: "production",
      authenticatedEntrypoints: [
        { resourceId: "Service*", reason: "Staging basic auth", stages: ["staging"] },
      ],
    });
    expect(wrongStage.models[0]?.status).toBe("violated");

    // 3. Declaring both services authenticated proves attack-path (with audit assumptions),
    //    while iam-escalation STILL catches post-auth AccountApp -> AccountProvisioner -> AccountDeployer!
    const bothAuth = await runFormalVerification(graph, {
      stage: "production",
      authenticatedEntrypoints: [
        { resourceId: "ServiceApi", reason: "Clerk JWT + API keys in apps/api" },
        { resourceId: "ServiceScanner", reason: "Shared secret + Turnstile in apps/scanner" },
      ],
    });
    const attack = bothAuth.models.find((m) => m.kind === "attack-path");
    const iam = bothAuth.models.find((m) => m.kind === "iam-escalation");
    expect(attack?.status).toBe("proved");
    expect(attack?.model.assumptions.some((a) => a.includes("ServiceApi") && a.includes("Clerk JWT"))).toBe(true);
    expect(iam?.status).toBe("violated");
    expect(iam?.violatedInvariantName).toBe("noDeployIdentityTakeover");
    expect(iam?.trace[1]?.action).toBe("compromiseAuthenticatedWorkload_ServiceApi");

    const pretty = formatFormalVerificationPretty(bothAuth, { color: false });
    expect(pretty).toContain("Assumed: Authenticated entrypoint (config): ServiceApi — Clerk JWT + API keys in apps/api");
    const md = formatFormalVerificationMarkdown(bothAuth);
    expect(md).toContain("Authenticated entrypoint (config): ServiceApi");
  });

  test("honors inline // alchesec-auth annotations (line-adjacent and named) in verify and MCP", async () => {
    const code = `
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const Vault = Cloudflare.R2.Bucket("Vault", {
  publicAccess: false,
  retain: true,
});

// alchesec-auth PublicApi: Clerk JWT verified in apps/api middleware
export default Alchemy.Stack(
  "inline-auth-demo",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Cloudflare.StateStore(),
  },
  Effect.gen(function* () {
    const api = yield* Cloudflare.Worker(
      "PublicApi",
      { domains: ["api.example.com"] },
      Effect.gen(function* () {
        const vault = yield* Cloudflare.R2.ReadOnlyBucket(Vault);
        return {
          fetch: Effect.gen(function* () {
            const obj = yield* vault.get("item.json");
            return new Response(obj ? "ok" : "none");
          }),
        };
      }).pipe(Effect.provide(Cloudflare.R2.ReadOnlyBucketBinding)),
    );
    return { url: api.url };
  }),
);
`;

    const graph = analyzeAlchemySnippet(code, "inline-auth.run.ts");
    const report = await runFormalVerification(graph, { mode: "attack-path" });
    expect(report.models[0]?.status).toBe("proved");
    expect(
      report.models[0]?.model.assumptions.some(
        (a) => a.includes("Authenticated entrypoint (annotation): PublicApi") && a.includes("Clerk JWT"),
      ),
    ).toBe(true);

    // Also test line-adjacent `// alchesec-auth: <reason>`
    const adjacentCode = code
      .replace("// alchesec-auth PublicApi: Clerk JWT verified in apps/api middleware\n", "")
      .replace(
        '    const api = yield* Cloudflare.Worker(',
        '    // alchesec-auth: Session cookie verified upstream\n    const api = yield* Cloudflare.Worker(',
      );
    const adjGraph = analyzeAlchemySnippet(adjacentCode, "adjacent-auth.run.ts");
    const adjReport = await runFormalVerification(adjGraph, { mode: "attack-path" });
    expect(adjReport.models[0]?.status).toBe("proved");
    expect(
      adjReport.models[0]?.model.assumptions.some((a) =>
        a.includes("Session cookie verified upstream"),
      ),
    ).toBe(true);

    // Test MCP verify_alchemy_stack with authenticatedEntrypoints parameter
    const plainCode = code.replace(
      "// alchesec-auth PublicApi: Clerk JWT verified in apps/api middleware\n",
      "",
    );
    const mcpResp = await handleMcpRequestAsync({
      jsonrpc: "2.0",
      id: 99,
      method: "tools/call",
      params: {
        name: "verify_alchemy_stack",
        arguments: {
          code: plainCode,
          model: "attack-path",
          authenticatedEntrypoints: ["PublicApi"],
        },
      },
    });
    const text = (mcpResp?.result as { content: Array<{ text: string }> }).content[0]?.text ?? "";
    const parsed = JSON.parse(text) as { allProved: boolean; models: Array<{ status: string; assumptions: string[] }> };
    expect(parsed.allProved).toBe(true);
    expect(parsed.models[0]?.status).toBe("proved");
    expect(parsed.models[0]?.assumptions.some((a) => a.includes("PublicApi"))).toBe(true);
  });

  test("issue #27: proves attack-path when Cloudflare Worker is guarded via v2 access prop", async () => {
    const code = `
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";
import { protect } from "alchemy/RemovalPolicy";

export const Bucket = Cloudflare.R2.Bucket("Bucket", {}).pipe(protect());

export default Alchemy.Stack(
  "access-guarded",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Cloudflare.state(),
  },
  Effect.gen(function* () {
    const api = yield* Cloudflare.Worker(
      "Api",
      {
        main: import.meta.url,
        access: { policies: [{ decision: "allow", include: [{ email: { email: "dev@example.com" } }] }] },
      },
      Effect.gen(function* () {
        const bucket = yield* Cloudflare.R2.ReadWriteBucket(Bucket);
        return { fetch: Effect.succeed(new Response("ok")) };
      }),
    );
    return { api };
  }),
);
`;
    const graph = analyzeAlchemySnippet(code, "access-guarded.run.ts");
    const report = await runFormalVerification(graph);
    expect(report.tlaAvailable).toBe(true);
    expect(report.allProved).toBe(true);
    expect(report.totalViolations).toBe(0);
  });
});
