import { describe, expect, test } from "bun:test";
import { resolve } from "node:path";
import { analyzeAlchemyProject, analyzeAlchemySnippet } from "@alchesec/analyzer-ast";
import { compareGraphs, computeStateVsAstDiff, enrichGraphWithState, parseAlchemyPlanOutput } from "@alchesec/analyzer-state";
import { applyAutofixes, evaluateRules } from "@alchesec/core";
import { ALL_RULES } from "@alchesec/rules";

const EXAMPLES_DIR = resolve(import.meta.dir, "../../../examples");

describe("Rule catalog integrity", () => {
  test("ships 78 unique rules with compliance metadata", () => {
    expect(ALL_RULES.length).toBe(78);
    const ids = new Set(ALL_RULES.map((r) => r.id));
    expect(ids.size).toBe(78);
    for (const rule of ALL_RULES) {
      expect(rule.compliance.soc2?.length || rule.compliance.iso27001?.length).toBeGreaterThan(0);
    }
  });
});

describe("Alchemy Core & Cloudflare v2 example", () => {
  test("detects secrets, state backend, over-privileged binding, public R2, CORS, Access, DNS", () => {
    const graph = analyzeAlchemyProject(resolve(EXAMPLES_DIR, "vulnerable-cloudflare-v2"), {
      deep: true,
    });
    const res = evaluateRules(graph, ALL_RULES, { deep: true });
    const ruleIds = new Set(res.activeFindings.map((f) => f.ruleId));

    expect(graph.detectedVersion).toBe("v2");
    expect(ruleIds.has("ALC-SEC-001")).toBe(true);
    expect(ruleIds.has("ALC-SEC-002")).toBe(true);
    expect(ruleIds.has("ALC-STATE-003")).toBe(true);
    expect(ruleIds.has("ALC-STATE-004")).toBe(true);
    expect(ruleIds.has("ALC-RES-001")).toBe(true);
    expect(ruleIds.has("ALC-IAM-001")).toBe(true);
    expect(ruleIds.has("ALC-PATH-001")).toBe(true);
    expect(ruleIds.has("CF-WKR-001")).toBe(true);
    expect(ruleIds.has("CF-WKR-002")).toBe(true);
    expect(ruleIds.has("CF-WKR-003")).toBe(true);
    expect(ruleIds.has("CF-WKR-004")).toBe(true);
    expect(ruleIds.has("CF-R2-001")).toBe(true);
    expect(ruleIds.has("CF-R2-002")).toBe(true);
    expect(ruleIds.has("CF-D1-001")).toBe(true);
    expect(ruleIds.has("CF-ACC-001")).toBe(true);
    expect(ruleIds.has("CF-DNS-001")).toBe(true);
    expect(ruleIds.has("CF-WAF-001")).toBe(true);
    expect(ruleIds.has("CF-LOG-001")).toBe(true);
    expect(res.shouldFail).toBe(true);
  });

  test("produces zero findings on a hardened Cloudflare v2 stack", () => {
    const hardened = `
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";
import * as Config from "effect/Config";

export const Uploads = Cloudflare.R2.Bucket("Uploads", {
  publicAccess: false,
  removalPolicy: "retain",
});

export const PrimaryDb = Cloudflare.D1.Database("PrimaryDb", {
  deletionProtection: true,
  removalPolicy: "retain",
});

export default Alchemy.Stack(
  "hardened-cf",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Cloudflare.state(),
    encryption: StateEncryption,
  },
  Effect.gen(function* () {
    const api = yield* Cloudflare.Worker(
      "Api",
      {
        domains: ["api.example.com"],
        url: false,
        compatibilityDate: "2025-10-01",
        observability: { enabled: true },
        env: { STRIPE_SECRET_KEY: Config.redacted("STRIPE_SECRET_KEY") },
      },
      Effect.gen(function* () {
        const bucket = yield* Cloudflare.R2.ReadOnlyBucket(Uploads);
        return {
          fetch: Effect.gen(function* () {
            yield* requireAuth();
            const obj = yield* bucket.get("doc.txt");
            return new Response(obj ? "ok" : "missing");
          }),
        };
      }).pipe(Effect.provide(Cloudflare.R2.ReadOnlyBucketBinding)),
    );
    return { api };
  }),
);
`;
    const graph = analyzeAlchemySnippet(hardened);
    const res = evaluateRules(graph, ALL_RULES, { deep: true, stage: "prod" });
    expect(res.activeFindings).toEqual([]);
    expect(res.summary.securityScore).toBe(100);
  });
});

describe("AWS + GCP + Docker v2 example", () => {
  test("detects AWS, GCP, and Docker misconfigurations", () => {
    const graph = analyzeAlchemyProject(resolve(EXAMPLES_DIR, "vulnerable-aws-gcp-v2"), {
      deep: true,
    });
    const res = evaluateRules(graph, ALL_RULES, { deep: true });
    const ids = new Set(res.activeFindings.map((f) => f.ruleId));

    expect(ids.has("AWS-S3-001")).toBe(true);
    expect(ids.has("AWS-S3-002")).toBe(true);
    expect(ids.has("AWS-S3-003")).toBe(true);
    expect(ids.has("AWS-IAM-001")).toBe(true);
    expect(ids.has("AWS-LAM-001")).toBe(true);
    expect(ids.has("AWS-LAM-002")).toBe(true);
    expect(ids.has("AWS-VPC-001")).toBe(true);
    expect(ids.has("AWS-RDS-001")).toBe(true);
    expect(ids.has("GCP-GCS-001")).toBe(true);
    expect(ids.has("GCP-GCS-002")).toBe(true);
    expect(ids.has("GCP-IAM-001")).toBe(true);
    expect(ids.has("GCP-IAM-002")).toBe(true);
    expect(ids.has("GCP-SQL-001")).toBe(true);
    expect(ids.has("ALC-SUPPLY-001")).toBe(true);
  });

  test("covers remaining AWS, GCP, and CF KV rules", () => {
    const snippet = `
import * as AWS from "@alchemy.run/aws";
import * as GCP from "@alchemy.run/gcp";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const role = AWS.IAM.Role("OpenRole", { assumeRolePolicy: { Principal: "*" } });
export const tbl = AWS.DynamoDB.Table("Orders", { removalPolicy: "retain" });
export const q = AWS.SQS.Queue("Jobs", { removalPolicy: "retain" });
export const svc = AWS.ECS.Service("Runner", { privileged: true });
export const fn = GCP.Function("Webhook", { allowUnauthenticated: true });
export const fs = GCP.Firestore.Database("MainDb", { removalPolicy: "retain" });
export const sub = GCP.PubSub.Subscription("EventsSub", { removalPolicy: "retain" });
export const proj = GCP.Project("ProdProj", {});
export const wkr = Cloudflare.Worker("KvWorker", { compatibilityDate: "2025-10-01", observability: { enabled: true } }, Effect.gen(function* () {
  kv.put("session:user1", "val");
}));
`;
    const graph = analyzeAlchemySnippet(snippet);
    const res = evaluateRules(graph, ALL_RULES, { stage: "prod" });
    const ids = new Set(res.activeFindings.map((f) => f.ruleId));

    expect(ids.has("AWS-IAM-002")).toBe(true);
    expect(ids.has("AWS-DDB-001")).toBe(true);
    expect(ids.has("AWS-SQS-001")).toBe(true);
    expect(ids.has("AWS-ECS-001")).toBe(true);
    expect(ids.has("GCP-FN-001")).toBe(true);
    expect(ids.has("GCP-FN-002")).toBe(true);
    expect(ids.has("GCP-FS-001")).toBe(true);
    expect(ids.has("GCP-PS-001")).toBe(true);
    expect(ids.has("GCP-LOG-001")).toBe(true);
    expect(ids.has("CF-KV-001")).toBe(true);
  });
});

describe("Alchemy v1 + .alchemy/state + deep cross-file + plan diff", () => {
  test("detects plaintext secret in state without leaking raw password, ignores encrypted @secret, detects destructive state diff", () => {
    const dir = resolve(EXAMPLES_DIR, "vulnerable-alchemy-v1");
    const graph = analyzeAlchemyProject(dir, { deep: true });
    enrichGraphWithState(graph);
    graph.planDiff = computeStateVsAstDiff(graph);

    const res = evaluateRules(graph, ALL_RULES, { deep: true });
    const ids = new Set(res.activeFindings.map((f) => f.ruleId));

    expect(graph.detectedVersion).toBe("v1");
    expect(ids.has("ALC-STATE-001")).toBe(true);
    expect(ids.has("ALC-STATE-002")).toBe(true);
    expect(ids.has("ALC-PLAN-001")).toBe(true);
    // Alchemy v1 Cloudflare bindings do not support ReadOnly R2 narrowing, so ALC-IAM-001 should not false-positive
    expect(ids.has("ALC-IAM-001")).toBe(false);

    // Ensure raw plaintext secret value is NEVER leaked in any finding message
    const allText = JSON.stringify(res.findings);
    expect(allText).not.toContain("SuperSecretPass123!");
    // Encrypted @secret envelope must not be flagged
    expect(allText).not.toContain("encryptedToken");
  });

  test("compareGraphs detects privilege escalations and destructive stateful removals", () => {
    const base = analyzeAlchemySnippet(`
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";
export const Db = Cloudflare.D1.Database("UsersDb", { removalPolicy: "retain" });
export const Bucket = Cloudflare.R2.Bucket("Docs", { removalPolicy: "retain" });
export const Api = Cloudflare.Worker("Api", {}, Effect.gen(function* () {
  const b = yield* Cloudflare.R2.ReadOnlyBucket(Bucket);
  return b.get("a");
}));
`);
    const head = analyzeAlchemySnippet(`
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";
export const Bucket = Cloudflare.R2.Bucket("Docs", { removalPolicy: "retain" });
export const Api = Cloudflare.Worker("Api", {}, Effect.gen(function* () {
  const b = yield* Cloudflare.R2.ReadWriteBucket(Bucket);
  return b.get("a");
}));
`);
    head.planDiff = compareGraphs(base, head);
    const res = evaluateRules(head, ALL_RULES, { deep: true });
    const ids = new Set(res.activeFindings.map((f) => f.ruleId));

    expect(head.planDiff.blastRadius).toBe("critical");
    expect(ids.has("ALC-PLAN-001")).toBe(true);
    expect(ids.has("ALC-PLAN-002")).toBe(true);
  });

  test("parseAlchemyPlanOutput flags destructive stateful deletions", () => {
    const planText = `
+ create AuthWorker (cloudflare:worker)
- delete ProdDatabase (cloudflare:d1:database)
`;
    const diff = parseAlchemyPlanOutput(planText);
    expect(diff.blastRadius).toBe("critical");
    expect(diff.changes.some((c) => c.resourceId === "ProdDatabase" && c.action === "delete")).toBe(true);
  });
});

describe("Inline suppressions & safe AST autofix round-trip", () => {
  test("suppresses findings with inline alchesec-ignore and preserves audit reason", () => {
    const code = `
import * as Cloudflare from "@alchemy.run/cloudflare";
// alchesec-ignore CF-R2-001: Public marketing assets bucket
export const Assets = Cloudflare.R2.Bucket("Assets", { publicAccess: true, removalPolicy: "retain" });
`;
    const graph = analyzeAlchemySnippet(code);
    const res = evaluateRules(graph, ALL_RULES, { stage: "prod" });
    expect(res.activeFindings.filter((f) => f.ruleId === "CF-R2-001")).toHaveLength(0);
    expect(res.suppressedFindings).toHaveLength(1);
    expect(res.suppressedFindings[0]?.suppressed?.reason).toBe("Public marketing assets bucket");
  });

  test("safe autofix re-parses cleanly and eliminates targeted findings on re-scan", () => {
    const code = `
import * as AWS from "@alchemy.run/aws";
export const bucket = AWS.S3.Bucket("Logs", { encryption: { algorithm: "AES256" }, versioning: true, removalPolicy: "retain" });
`;
    const graph = analyzeAlchemySnippet(code, "alchemy.run.ts");
    const first = evaluateRules(graph, ALL_RULES, { stage: "prod" });
    expect(first.activeFindings.map((f) => f.ruleId)).toEqual(["AWS-S3-001"]);

    const fixed = applyAutofixes(first.activeFindings, graph.fileContents, { dryRun: true });
    expect(fixed.totalFixesApplied).toBe(1);
    const patchedCode = fixed.appliedFiles[0]!.after;

    const secondGraph = analyzeAlchemySnippet(patchedCode, "alchemy.run.ts");
    const second = evaluateRules(secondGraph, ALL_RULES, { stage: "prod" });
    expect(second.activeFindings).toEqual([]);
  });

  test("handles real-world Alchemy v2 curried class syntax, nested compatibility.date, forceDestroy, and conditional stateStore", () => {
    const realWorldV2 = `
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const Database = Cloudflare.D1.Database("Database", { forceDestroy: true });

export default class Api extends Cloudflare.Worker<Api>()(
  "Api",
  {
    main: import.meta.url,
    compatibility: { date: "2026-09-25" },
    observability: { enabled: true },
  },
  Effect.gen(function* () {
    const d1 = yield* Cloudflare.D1.QueryDatabase(Database);
    return { fetch: Effect.succeed(d1) };
  }),
) {}

export const Stack = Alchemy.Stack(
  "real-stack",
  {
    stage: "prod",
    stateStore: (scope: any) =>
      scope.local ? new FileSystemStateStore(scope) : new CloudflareStateStore(scope),
  },
  Effect.gen(function* () {
    return {};
  }),
);
`;
    const graph = analyzeAlchemySnippet(realWorldV2);
    const res = evaluateRules(graph, ALL_RULES, { deep: true, stage: "prod" });
    const ids = new Set(res.activeFindings.map((f) => f.ruleId));

    // Curried class Worker and D1 resource + binding edge extracted!
    expect(graph.resources.map((r) => r.id)).toContain("Api");
    expect(graph.resources.map((r) => r.id)).toContain("Database");
    expect(graph.bindings.some((b) => b.fromResourceId === "Api" && b.toResourceId === "Database")).toBe(true);
    // forceDestroy: true flagged in ALC-RES-001
    expect(ids.has("ALC-RES-001")).toBe(true);
    // Public curried Api -> Database flagged in ALC-PATH-001
    expect(ids.has("ALC-PATH-001")).toBe(true);
    // Nested compatibility.date suppresses false positive on CF-WKR-002
    expect(ids.has("CF-WKR-002")).toBe(false);
    // Conditional dev-local / prod-remote stateStore suppresses false positive on ALC-STATE-003
    expect(ids.has("ALC-STATE-003")).toBe(false);
  });

  test("recognizes .pipe(retain()) on Alchemy v2 stateful resources and exempts OIDC claim keys in ALC-SEC-001", () => {
    const snippet = `
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as AWS from "@alchemy.run/aws";

export const Index = Cloudflare.D1.Database("Index", {
  name: "prod-index",
}).pipe(adopt(true), retain());

export const Role = AWS.IAM.Role("GitHubActionsRole", {
  assumeRolePolicy: {
    Statement: [{
      Effect: "Allow",
      Principal: { Federated: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
      Condition: {
        StringEquals: {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        },
      },
    }],
  },
});
`;
    const graph = analyzeAlchemySnippet(snippet);
    const res = evaluateRules(graph, ALL_RULES, { stage: "prod" });
    const ids = new Set(res.activeFindings.map((f) => f.ruleId));

    expect(ids.has("ALC-RES-001")).toBe(false);
    expect(ids.has("CF-D1-001")).toBe(false);
    expect(ids.has("ALC-SEC-001")).toBe(false);
  });

  test("detects ALC-SEC-003 fallback secrets, ALC-SEC-004 plaintext HTTP, ALC-TLS-001 disabled TLS, and ALC-STATE-005 missing .gitignore entry", () => {
    const snippet = `
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Config from "effect/Config";

const pw = process.env.ALCHEMY_PASSWORD ?? "hardcoded-state-password-123";
const kid = Config.String("AUTH_ACCESS_TOKEN_KID").pipe(Config.withDefault("v1"));
const dbTls = { ssl: { rejectUnauthorized: false } };

export const Api = Cloudflare.Worker("Api", {
  compatibilityDate: "2026-01-01",
  observability: { enabled: true },
  env: {
    WEBHOOK_URL: "http://hooks.partner.io/events",
    LOCAL_DEV: "http://localhost:3000",
  },
});
`;
    const graph = analyzeAlchemySnippet(snippet);
    // Simulate a repo with a .gitignore missing .alchemy/
    graph.stateContext.gitignorePath = ".gitignore";
    graph.stateContext.alchemyDirGitIgnored = false;
    graph.fileContents[".gitignore"] = "node_modules/\n";

    const res = evaluateRules(graph, ALL_RULES, { stage: "prod" });
    const ids = new Set(res.activeFindings.map((f) => f.ruleId));

    expect(ids.has("ALC-SEC-003")).toBe(true);
    // Non-secret KID should NOT be flagged by ALC-SEC-003
    expect(res.activeFindings.filter((f) => f.ruleId === "ALC-SEC-003")).toHaveLength(1);
    expect(ids.has("ALC-SEC-004")).toBe(true);
    // localhost should NOT be flagged by ALC-SEC-004
    expect(res.activeFindings.filter((f) => f.ruleId === "ALC-SEC-004")).toHaveLength(1);
    expect(ids.has("ALC-TLS-001")).toBe(true);
    expect(ids.has("ALC-STATE-005")).toBe(true);
  });

  test("issue #28: CF-D1-001 accepts .pipe(protect()), rejects .pipe(protect(false)), and v2 autofix pipes protect() instead of invalid props", () => {
    const protectedSnippet = `
import * as Cloudflare from "@alchemy.run/cloudflare";
import { protect } from "alchemy/RemovalPolicy";

export const Index = Cloudflare.D1.Database("Index", { migrations: "./migrations" }).pipe(protect());
export const Files = Cloudflare.R2.Bucket("Files", {}).pipe(protect());
`;
    const protectedGraph = analyzeAlchemySnippet(protectedSnippet);
    const protectedRes = evaluateRules(protectedGraph, ALL_RULES, { stage: "prod" });
    const protectedIds = new Set(protectedRes.activeFindings.map((f) => f.ruleId));
    expect(protectedIds.has("CF-D1-001")).toBe(false);
    expect(protectedIds.has("ALC-RES-001")).toBe(false);

    // .pipe(protect(false)) must NOT count as protected
    const disabledSnippet = `
import * as Cloudflare from "@alchemy.run/cloudflare";
import { protect } from "alchemy/RemovalPolicy";

export const Index = Cloudflare.D1.Database("Index", { migrations: "./migrations" }).pipe(protect(false));
`;
    const disabledGraph = analyzeAlchemySnippet(disabledSnippet);
    const disabledRes = evaluateRules(disabledGraph, ALL_RULES, { stage: "prod" });
    const disabledIds = new Set(disabledRes.activeFindings.map((f) => f.ruleId));
    expect(disabledIds.has("CF-D1-001")).toBe(true);
    expect(disabledIds.has("ALC-RES-001")).toBe(true);

    // Unprotected v2 D1 autofix should add `import { protect } from "alchemy/RemovalPolicy"` and `.pipe(protect())`,
    // NOT insert `deletionProtection: true` or `removalPolicy: "retain"`
    const unprotectedV2 = `
import * as Cloudflare from "@alchemy.run/cloudflare";

export const Index = Cloudflare.D1.Database("Index", { migrations: "./migrations" });
`;
    const v2Graph = analyzeAlchemySnippet(unprotectedV2, "alchemy.run.ts");
    const v2Res = evaluateRules(v2Graph, ALL_RULES, { stage: "prod" });
    const v2Fixed = applyAutofixes(v2Res.activeFindings, v2Graph.fileContents, { dryRun: true });
    expect(v2Fixed.appliedFiles).toHaveLength(1);
    const patched = v2Fixed.appliedFiles[0]!.after;
    expect(patched).toContain('import { protect } from "alchemy/RemovalPolicy";');
    expect(patched).toContain('.pipe(protect())');
    expect(patched).not.toContain("deletionProtection");
    expect(patched).not.toContain("removalPolicy");
    // Re-scanning patched code must have zero CF-D1-001 / ALC-RES-001 findings
    const recheck = evaluateRules(analyzeAlchemySnippet(patched, "alchemy.run.ts"), ALL_RULES, {
      stage: "prod",
    });
    expect(recheck.activeFindings).toEqual([]);
  });

  test("issue #27: ALC-PATH-001 recognizes Cloudflare Worker/Website access prop and rejects empty or permissive policies", () => {
    const inlineAccess = `
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const Bucket = Cloudflare.R2.Bucket("Bucket", {}).pipe(protect());

export default Cloudflare.Worker(
  "Api",
  {
    main: import.meta.url,
    compatibilityDate: "2026-01-01",
    observability: { enabled: true },
    access: { policies: [{ decision: "allow", include: [{ email: { email: "dev@example.com" } }] }] },
  },
  Effect.gen(function* () {
    const bucket = yield* Cloudflare.R2.ReadWriteBucket(Bucket);
    return { fetch: Effect.succeed(new Response("ok")) };
  }),
);
`;
    const inlineGraph = analyzeAlchemySnippet(inlineAccess);
    const inlineRes = evaluateRules(inlineGraph, ALL_RULES, { deep: true, stage: "prod" });
    expect(inlineRes.activeFindings.map((f) => f.ruleId)).not.toContain("ALC-PATH-001");
    expect(inlineRes.activeFindings.map((f) => f.ruleId)).not.toContain("CF-ACC-001");

    const refAppAccess = `
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const Bucket = Cloudflare.R2.Bucket("Bucket", {}).pipe(protect());
export const MyApp = Cloudflare.Access.Application("MyApp", {
  policies: [{ decision: "allow", include: [{ emailDomain: { domain: "example.com" } }] }],
});

export default Cloudflare.Worker(
  "Api",
  {
    main: import.meta.url,
    compatibilityDate: "2026-01-01",
    observability: { enabled: true },
    access: MyApp,
  },
  Effect.gen(function* () {
    const bucket = yield* Cloudflare.R2.ReadWriteBucket(Bucket);
    return { fetch: Effect.succeed(new Response("ok")) };
  }),
);
`;
    const refGraph = analyzeAlchemySnippet(refAppAccess);
    const refRes = evaluateRules(refGraph, ALL_RULES, { deep: true, stage: "prod" });
    expect(refRes.activeFindings.map((f) => f.ruleId)).not.toContain("ALC-PATH-001");

    // Empty or permissive access policies must STILL trigger ALC-PATH-001 (and CF-ACC-001 for everyone)
    const openAccess = `
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const Bucket = Cloudflare.R2.Bucket("Bucket", {}).pipe(protect());

export default Cloudflare.Worker(
  "Api",
  {
    main: import.meta.url,
    compatibilityDate: "2026-01-01",
    observability: { enabled: true },
    access: { policies: [{ decision: "allow", include: [{ everyone: {} }] }] },
  },
  Effect.gen(function* () {
    const bucket = yield* Cloudflare.R2.ReadWriteBucket(Bucket);
    return { fetch: Effect.succeed(new Response("ok")) };
  }),
);
`;
    const openGraph = analyzeAlchemySnippet(openAccess);
    const openRes = evaluateRules(openGraph, ALL_RULES, { deep: true, stage: "prod" });
    const openIds = new Set(openRes.activeFindings.map((f) => f.ruleId));
    expect(openIds.has("ALC-PATH-001")).toBe(true);
    expect(openIds.has("CF-ACC-001")).toBe(true);

    const emptyAccess = `
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export const Bucket = Cloudflare.R2.Bucket("Bucket", {}).pipe(protect());

export default Cloudflare.Worker(
  "Api",
  {
    main: import.meta.url,
    access: { policies: [] },
  },
  Effect.gen(function* () {
    const bucket = yield* Cloudflare.R2.ReadWriteBucket(Bucket);
    return { fetch: Effect.succeed(new Response("ok")) };
  }),
);
`;
    const emptyGraph = analyzeAlchemySnippet(emptyAccess);
    const emptyRes = evaluateRules(emptyGraph, ALL_RULES, { deep: true, stage: "prod" });
    expect(emptyRes.activeFindings.map((f) => f.ruleId)).toContain("ALC-PATH-001");
  });

  test("issue #29: ALC-STATE-004 treats Cloudflare.state() as encrypted at rest while still flagging unencrypted local state", () => {
    const cfStateStack = `
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import { protect } from "alchemy/RemovalPolicy";

export default Alchemy.Stack(
  "app",
  { providers: Cloudflare.providers(), state: Cloudflare.state() },
  Effect.gen(function* () {
    const token = yield* Config.redacted("API_TOKEN");
    const kv = yield* Cloudflare.KV.Namespace("Cache", {}).pipe(protect());
    return { kv, token };
  }),
);
`;
    const cfGraph = analyzeAlchemySnippet(cfStateStack);
    const cfRes = evaluateRules(cfGraph, ALL_RULES, { stage: "prod" });
    expect(cfRes.activeFindings.map((f) => f.ruleId)).not.toContain("ALC-STATE-004");

    // Local state without StateEncryption must still trigger ALC-STATE-004
    const localStateStack = cfStateStack.replace("Cloudflare.state()", "Alchemy.localState()");
    const localGraph = analyzeAlchemySnippet(localStateStack);
    const localRes = evaluateRules(localGraph, ALL_RULES, { stage: "prod" });
    expect(localRes.activeFindings.map((f) => f.ruleId)).toContain("ALC-STATE-004");
  });

  test("CF-WKR-001 recognizes dynamic prod-disabled workers.dev guards like url: !isProd", () => {
    const base = (urlExpr: string) => `
import alchemy from "alchemy";
import { Worker } from "alchemy/cloudflare";

const stage = process.env.ALCHEMY_STAGE || "prod";
const isProd = stage === "prod";

const app = await alchemy("ci-cache", { stage, password: process.env.ALCHEMY_PASSWORD });
export const worker = await Worker("ci-cache-worker", {
  entrypoint: "./src/worker.ts",
  compatibilityDate: "2026-07-01",
  ...(isProd ? { domains: ["ci-cache.example.com"] } : {}),
  url: ${urlExpr},
  observability: { enabled: true },
});
await app.finalize();
`;

    for (const safeExpr of [
      "!isProd",
      'stage !== "prod"',
      "isProd ? false : true",
      "isDev",
    ]) {
      const g = analyzeAlchemySnippet(base(safeExpr));
      const r = evaluateRules(g, ALL_RULES, { stage: "prod" });
      expect(r.activeFindings.map((f) => f.ruleId)).not.toContain("CF-WKR-001");
    }

    for (const unsafeExpr of ["true", "isProd ? true : false"]) {
      const g = analyzeAlchemySnippet(base(unsafeExpr));
      const r = evaluateRules(g, ALL_RULES, { stage: "prod" });
      expect(r.activeFindings.map((f) => f.ruleId)).toContain("CF-WKR-001");
    }
  });

  test.each([
    [`{ domain: "api.example.com" }`, true],
    [`{ domain: { name: "api.example.com" }, workersDev: { previewsEnabled: false } }`, true],
    [`{ workersDev: { enabled: true } }`, true],
    [`{ domain: "api.example.com", workersDev: false }`, false],
    [`{ domain: "api.example.com", workersDev: { enabled: false } }`, false],
    [`{ domain: null }`, false],
    [`{}`, false],
  ] as Array<[string, boolean]>)("CF-WKR-001 on Alchemy v2 Worker props %s: %p", (props, flagged) => {
    const graph = analyzeAlchemySnippet(
      `import * as Cloudflare from "@alchemy.run/cloudflare";\nexport const Api = Cloudflare.Worker("Api", ${props});\n`,
    );
    const ids = evaluateRules(graph, ALL_RULES, { stage: "prod" }).activeFindings.map((f) => f.ruleId);
    expect(ids.includes("CF-WKR-001")).toBe(flagged);
  });
});
