import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { analyzeAlchemyProject } from "@alchesec/analyzer-ast";
import { computeStateVsAstDiff, enrichGraphWithState } from "@alchesec/analyzer-state";
import { evaluateRules } from "@alchesec/core";
import { ALL_RULES } from "@alchesec/rules";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "alchesec-state-"));
  write("alchemy.run.ts", `import * as Cloudflare from "@alchemy.run/cloudflare";\nexport const A = Cloudflare.R2.Bucket("Assets", {});\n`);
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function write(path: string, content: string) {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), content);
}

// Row layout captured from alchemy@2.0.0-beta.88 `localState()`.
const row = (fqn: string, resourceType: string, extra: object = {}) =>
  JSON.stringify({
    status: "created", fqn, logicalId: fqn.split("/").pop(), instanceId: "3a70", resourceType,
    props: {}, attr: {}, bindings: [], providerVersion: 0, downstream: [], removalPolicy: "destroy", ...extra,
  }, null, 2);
const writeRow = (fqn: string, type: string, extra?: object, stage = "prod") =>
  write(`.alchemy/state/demo/${stage}/${fqn.replaceAll("/", "__")}.json`, row(fqn, type, extra));

function scan(stage?: string) {
  const graph = analyzeAlchemyProject(dir);
  enrichGraphWithState(graph);
  const diff = computeStateVsAstDiff(graph, { stage });
  graph.planDiff = diff;
  const findings = evaluateRules(graph, ALL_RULES, {}).findings;
  return {
    graph,
    diff,
    deletes: diff.changes.filter((c) => c.action === "delete").map((c) => c.resourceId),
    planFindings: findings.filter((f) => f.ruleId === "ALC-PLAN-001").map((f) => f.resourceId),
    secrets: findings.filter((f) => f.ruleId === "ALC-STATE-002"),
    text: JSON.stringify(findings),
  };
}

describe("Alchemy v2 state rows", () => {
  test("a database removed from source is a critical deletion", () => {
    writeRow("Db", "Cloudflare.D1Database", { kind: "resource" });
    const { graph, diff, planFindings } = scan();
    expect(graph.stateContext.stateResources[0]).toMatchObject({
      id: "Db", fqn: "Db", stage: "prod", resourceType: "Cloudflare.D1Database", provider: "cloudflare", isStateful: true,
    });
    expect(diff.blastRadius).toBe("critical");
    expect(planFindings).toEqual(["Db"]);
  });

  test("near-miss types are not treated as data stores", () => {
    writeRow("Rt", "AWS.EC2.RouteTable");
    writeRow("Sg", "AWS.RDS.DBSubnetGroup");
    const { deletes, planFindings } = scan();
    expect(deletes.sort()).toEqual(["Rt", "Sg"]);
    expect(planFindings).toEqual([]);
  });

  test("actions, stack outputs, and other .alchemy files are not resources", () => {
    write(".alchemy/state/demo/prod/Migrate.json", JSON.stringify({ kind: "action", actionType: "Migrate", fqn: "Migrate", logicalId: "Migrate" }));
    write(".alchemy/state/demo/prod/__stack_output__.json", `{ "url": "https://x.dev" }`);
    write(".alchemy/state.format.json", `{ "format": 1 }`);
    write(".alchemy/version-check.json", `{ "latest": "2.0.0" }`);
    expect(scan().graph.stateContext.stateResources).toEqual([]);
  });

  test("resources still present in source are not deletions, even when their type is not cataloged", () => {
    write("db.ts", `import * as AWS from "@alchemy.run/aws";\nexport const Pg = AWS.RDS.DBInstance("Pg", {});\nexport const site = Cloudflare.Website.StaticSite("Site", {});\n`);
    writeRow("Pg", "AWS.RDS.DBInstance");
    writeRow("Site/Bucket", "AWS.S3.Bucket");
    expect(scan().deletes).toEqual([]);
  });

  test("resources kept by their removal policy are not destructive", () => {
    writeRow("Db", "Cloudflare.D1Database", { removalPolicy: "retain" });
    expect(scan()).toMatchObject({ deletes: [], planFindings: [] });
  });

  test("reports a resource once across stages, and only the requested stage", () => {
    writeRow("Db", "Cloudflare.D1Database");
    writeRow("Db", "Cloudflare.D1Database", {}, "dev");
    writeRow("Preview", "Cloudflare.D1Database", {}, "dev");
    expect(scan().deletes.sort()).toEqual(["Db", "Preview"]);
    expect(scan("prod").deletes).toEqual(["Db"]);
  });
});

describe("Alchemy v2 state secrets", () => {
  test("flags every plaintext Redacted value without leaking it", () => {
    writeRow("Api", "Cloudflare.Worker", {
      props: { env: { SESSION: { __redacted__: "hunter2" }, OPAQUE: { __redacted__: { user: "root", pin: 4821 } } } },
      attr: { text: { __redacted__: "955ed5b49d191de0bb1c304e19c5dcb2" }, empty: { __redacted__: "" } },
    });
    write(".alchemy/state/demo/prod/__stack_output__.json", `{ "a": { "__redacted__": "955ed5b49d191de0bb1c304e19c5dcb2" } }`);
    const { graph, secrets, text } = scan();
    expect(graph.stateContext.unencryptedSecrets.map((s) => s.keyPath).sort()).toEqual([
      "a", "attr.text", "props.env.OPAQUE", "props.env.SESSION",
    ]);
    expect(secrets.every((f) => f.severity === "critical")).toBe(true);
    for (const leak of ["hunter2", "4821", "955ed5b49d"]) expect(text).not.toContain(leak);
  });

  test("reads sealed files, ignoring sealed values but not plaintext beside them", () => {
    const sealed = (props: object) =>
      `alchemy:sealed:1:passphrase:d3JhcHBlZA==\n${row("Db", "Cloudflare.D1Database", { props })}`;
    write(".alchemy/state/demo/prod/Db.json", sealed({ password: { __sealed__: "aXYgY2lwaGVydGV4dCB0YWc=" } }));
    expect(scan()).toMatchObject({ deletes: ["Db"], secrets: [] });

    write(".alchemy/state/demo/prod/Db.json", sealed({ password: { __sealed__: "aXY=" }, url: "postgres://u:s3cretpw@db/x" }));
    expect(scan().secrets).toHaveLength(1);
  });
});
