import { describe, expect, test } from "bun:test";
import { analyzeAlchemySnippet } from "@alchesec/analyzer-ast";
import { applyAutofixes, evaluateRules } from "@alchesec/core";
import { ALL_RULES } from "@alchesec/rules";

const V2_IMPORTS = `import { protect } from "alchemy/RemovalPolicy";
import * as AWS from "@alchemy.run/aws";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as GCP from "@alchemy.run/gcp";
`;

function scan(code: string) {
  const graph = analyzeAlchemySnippet(code, "alchemy.run.ts");
  return { graph, result: evaluateRules(graph, ALL_RULES, { stage: "prod" }) };
}

/** Fixes `code` and returns it with whitespace normalized, plus the rule IDs left on a rescan. */
function fix(code: string, imports = V2_IMPORTS) {
  const { graph, result } = scan(imports + code);
  const applied = applyAutofixes(result.activeFindings, graph.fileContents, { dryRun: true });
  const after = applied.appliedFiles[0]?.after ?? imports + code;
  return {
    code: after.slice(imports.length).replace(/\s+/g, " ").replace(/ ,/g, ",").trim(),
    remaining: scan(after).result.activeFindings.map((f) => f.ruleId),
  };
}

const BPA =
  "publicAccessBlock: { blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true }";

describe("autofix emits props accepted by current @alchemy.run/* v2 packages", () => {
  test.each([
    [
      "S3",
      `AWS.S3.Bucket("A", {}).pipe(protect());`,
      `AWS.S3.Bucket("A", { versioning: "Enabled", encryption: { sseAlgorithm: "AES256" }, ${BPA} }).pipe(protect());`,
    ],
    [
      "DynamoDB",
      `AWS.DynamoDB.Table("A", { partitionKey: "id" }).pipe(protect());`,
      `AWS.DynamoDB.Table("A", { partitionKey: "id", pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true } }).pipe(protect());`,
    ],
    [
      "Lambda",
      `AWS.Lambda.Function("A", { main: "./a.ts" });`,
      `AWS.Lambda.Function("A", { main: "./a.ts", tracing: "Active", logging: { retention: "90 days" } });`,
    ],
    [
      "Worker",
      `Cloudflare.Worker("A", { main: "./a.ts", workersDev: true });`,
      `Cloudflare.Worker("A", { main: "./a.ts", workersDev: false, observability: { enabled: true }, compatibility: { date: "2025-10-01" } });`,
    ],
    [
      "Firestore",
      `GCP.Firestore.Database("A", { location: "eur3" }).pipe(protect());`,
      `GCP.Firestore.Database("A", { location: "eur3", pointInTimeRecoveryEnablement: "POINT_IN_TIME_RECOVERY_ENABLED", deleteProtectionState: "DELETE_PROTECTION_ENABLED" }).pipe(protect());`,
    ],
  ])("%s, and the rescan is clean", (_name, before, after) => {
    expect(fix(before)).toEqual({ code: after, remaining: [] });
  });

  test("GCS never emits the nonexistent publicAccessPrevention prop, and keeps reporting it", () => {
    expect(fix(`GCP.Storage.Bucket("A", {}).pipe(protect());`)).toEqual({
      code: `GCP.Storage.Bucket("A", { versioning: true, uniformBucketLevelAccess: true }).pipe(protect());`,
      remaining: ["GCP-GCS-001"],
    });
  });

  test("Alchemy v1 Workers keep the v1 prop names", () => {
    const { code } = fix(`await Worker("A", { url: true });`, `import { Worker } from "alchemy/cloudflare";\n`);
    expect(code).toBe(
      `await Worker("A", { url: false, observability: { enabled: true }, compatibilityDate: "2025-10-01" });`,
    );
  });
});

describe("autofix edits existing config without breaking the call", () => {
  test("replaces literals and merges nested objects instead of duplicating keys", () => {
    const { code, remaining } = fix(
      `AWS.S3.Bucket("A", { versioning: "Suspended", encryption: { sseAlgorithm: "aws:kms" }, publicAccessBlock: { blockPublicAcls: false } }).pipe(protect());
Cloudflare.Worker("W", { compatibility: { flags: ["nodejs_compat"] }, observability: { enabled: false, headSamplingRate: 0.5 } });`,
    );
    expect(code).toBe(
      `AWS.S3.Bucket("A", { versioning: "Enabled", encryption: { sseAlgorithm: "aws:kms" }, publicAccessBlock: { blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true } }).pipe(protect()); ` +
        `Cloudflare.Worker("W", { compatibility: { flags: ["nodejs_compat"], date: "2025-10-01" }, observability: { enabled: true, headSamplingRate: 0.5 } });`,
    );
    expect(remaining).toEqual([]);
  });

  test("overrides a value inherited from a spread", () => {
    expect(
      fix(`const base = { sqsManagedSseEnabled: false };\nAWS.SQS.Queue("A", { ...base }).pipe(protect());`).code,
    ).toBe(
      `const base = { sqsManagedSseEnabled: false }; AWS.SQS.Queue("A", { ...base, sqsManagedSseEnabled: true }).pipe(protect());`,
    );
  });

  test.each([
    ["config passed as a variable", `const props = {};\nAWS.SQS.Queue("A", props).pipe(protect());`],
    ["shorthand property", `const sqsManagedSseEnabled = false;\nAWS.SQS.Queue("A", { sqsManagedSseEnabled }).pipe(protect());`],
    ["value is an expression", `AWS.SQS.Queue("A", { sqsManagedSseEnabled: flags.sse }).pipe(protect());`],
  ])("leaves the source untouched: %s", (_name, code) => {
    expect(fix(code)).toEqual({ code: code.replace(/\s+/g, " "), remaining: ["AWS-SQS-001"] });
  });

  test("several rules share one config object on an ID-only call", () => {
    const { code, remaining } = fix(`AWS.S3.Bucket("A").pipe(protect());`);
    expect(code).toBe(
      `AWS.S3.Bucket("A", { versioning: "Enabled", encryption: { sseAlgorithm: "AES256" }, ${BPA} }).pipe(protect());`,
    );
    expect(remaining).toEqual([]);
  });
});
