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
});
