import { describe, expect, test } from "bun:test";
import { analyzeAlchemySnippet } from "@alchesec/analyzer-ast";
import { InvalidPlanError, parseAlchemyPlanOutput } from "@alchesec/analyzer-state";
import { evaluateRules } from "@alchesec/core";
import { ALL_RULES } from "@alchesec/rules";

// Layout captured from alchemy@2.0.0-beta.88 (`alchemy plan | cat`).
const stamp = (line: string) => `[19:27:14.169] INFO: ${line}`;
const HEADER = ["Plan · prod", "Importing stack module", "Computing plan", "Plan ready (107ms)"];
const plan = (...lines: string[]) => [...HEADER, ...lines].map(stamp).join("\n");

const graph = () =>
  analyzeAlchemySnippet(`
import * as Cloudflare from "@alchemy.run/cloudflare";
export const Uploads = Cloudflare.R2.Bucket("Uploads", {});
export const Api = Cloudflare.Worker("Api", { main: "./api.ts" });
`);

const summarize = (text: string, g = graph()) =>
  parseAlchemyPlanOutput(text, g).changes.map((c) => [c.resourceId, c.action, c.isStateful]);

function planFindings(text: string, g = graph()) {
  g.planDiff = parseAlchemyPlanOutput(text, g);
  return evaluateRules(g, ALL_RULES, {})
    .activeFindings.filter((f) => f.ruleId === "ALC-PLAN-001")
    .map((f) => [f.resourceId, f.severity]);
}

describe("parseAlchemyPlanOutput (Alchemy v2)", () => {
  const FULL = plan(
    "Plan: 1 to update, 1 to replace, 1 to delete, 1 to orphaned, 2 binding changes",
    "[Api] update",
    "[Api/Old] unbind",
    "[Api/Uploads] create",
    "[Media/Db] delete",
    "[Kept] orphaned",
    "[Same] noop",
    "[Uploads] replace",
  );
  const EXPECTED: ReturnType<typeof summarize> = [
    ["Api", "update", false],
    ["Media/Db", "delete", true],
    ["Kept", "noop", false],
    ["Same", "noop", false],
    ["Uploads", "replace", true],
  ];

  test("reads resource rows, skips bindings, and treats orphaned resources as kept", () => {
    expect(summarize(FULL)).toEqual(EXPECTED);
    expect(planFindings(FULL)).toEqual([
      ["Media/Db", "critical"],
      ["Uploads", "critical"],
    ]);
  });

  test("ignores ANSI colors", () => {
    const colored = FULL.replaceAll("[Uploads]", "\x1b[33m[Uploads]\x1b[39m")
      .replaceAll(" replace", " \x1b[37mreplace\x1b[39m")
      .replaceAll("Plan:", "\x1b[1mPlan:\x1b[22m");
    expect(summarize(colored)).toEqual(EXPECTED);
  });

  test("--detailed property lines are not mistaken for changes", () => {
    const text = plan(
      "Plan: 1 to replace",
      "",
      "[Uploads] replace (local → live)",
      "  properties:",
      "  -   name: old",
      "  +   name: new",
      "  [Db] delete",
    );
    expect(summarize(text)).toEqual([["Uploads", "replace", true]]);
  });

  test("resolves the type of a deleted resource from state, over its name", () => {
    const g = graph();
    const row = (id: string, fqn: string, resourceType: string, isStateful: boolean) => ({
      id, fqn, resourceType, isStateful, provider: "aws" as const, stateFile: "x.json",
    });
    g.stateContext.stateResources = [
      row("Sessions", "Sessions", "AWS.DynamoDB.Table", true),
      row("DbProxy", "Net/DbProxy", "AWS.RDS.DBProxy", false),
    ];
    const text = plan("Plan: 2 to delete", "[Net/DbProxy] delete", "[Sessions] delete");
    expect(planFindings(text, g)).toEqual([["Sessions", "critical"]]);
  });

  test("a deletion of unknown type is surfaced as medium, or critical when the name says data", () => {
    expect(
      planFindings(plan("Plan: 3 to delete", "[RouteTable] delete", "[Sessions] delete", "[UsersDb] delete")),
    ).toEqual([
      ["UsersDb", "critical"],
      ["RouteTable", "medium"],
      ["Sessions", "medium"],
    ]);
  });

  test.each([plan("Plan: no resources"), plan("Plan: no changes", "[Api] noop")])(
    "an empty plan is valid",
    (text) => expect(planFindings(text)).toEqual([]),
  );

  test.each([
    ["empty input", ""],
    ["a failed plan", HEADER.slice(0, 2).map(stamp).join("\n")],
    ["a truncated plan", plan("Plan: 2 to delete", "[Uploads] delete")],
    ["an unrecognized layout", plan("Plan: 1 to delete", "└ Uploads  delete")],
  ])("rejects %s instead of passing", (_name, text) => {
    expect(() => parseAlchemyPlanOutput(text)).toThrow(InvalidPlanError);
  });
});
