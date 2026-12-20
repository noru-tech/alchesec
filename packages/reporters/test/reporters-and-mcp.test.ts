import { describe, expect, test } from "bun:test";
import { analyzeAlchemySnippet } from "@alchesec/analyzer-ast";
import { evaluateRules } from "@alchesec/core";
import { handleMcpRequest } from "@alchesec/mcp";
import {
  formatJson,
  formatMarkdownPrComment,
  formatNoruEvidence,
  formatPretty,
  formatSarif,
} from "@alchesec/reporters";
import { ALL_RULES } from "@alchesec/rules";

const SAMPLE = `
import * as Cloudflare from "@alchemy.run/cloudflare";
export const Uploads = Cloudflare.R2.Bucket("Uploads", { publicAccess: true });
`;

describe("Reporters (Pretty, SARIF 2.1.0, Markdown, JSON, Noru)", () => {
  const graph = analyzeAlchemySnippet(SAMPLE);
  const res = evaluateRules(graph, ALL_RULES, { stage: "prod" });

  test("SARIF 2.1.0 output contains schema, driver rules, and findings", () => {
    const sarif = JSON.parse(formatSarif(res)) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string; rules: unknown[] } }; results: unknown[] }>;
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.tool.driver.name).toBe("alchesec");
    expect(sarif.runs[0]?.tool.driver.rules.length).toBe(50);
    expect(sarif.runs[0]?.results.length).toBeGreaterThanOrEqual(2);
  });

  test("Noru evidence format includes frameworks, posture, and findings", () => {
    const noru = JSON.parse(formatNoruEvidence(res)) as {
      schemaVersion: string;
      evidenceType: string;
      frameworks: { soc2: { scorePercent: number }; iso27001: { scorePercent: number } };
      findings: unknown[];
    };
    expect(noru.schemaVersion).toBe("1.0");
    expect(noru.evidenceType).toBe("iac_security_scan");
    expect(typeof noru.frameworks.soc2.scorePercent).toBe("number");
    expect(noru.findings.length).toBeGreaterThanOrEqual(2);
  });

  test("Pretty, Markdown, and JSON reporters render cleanly", () => {
    expect(formatPretty(res, { color: false, showCompliance: true })).toContain("CF-R2-001");
    expect(formatMarkdownPrComment(res)).toContain("<!-- alchesec-pr-comment -->");
    expect(JSON.parse(formatJson(res)).tool).toBe("alchesec");
  });
});

describe("MCP Server JSON-RPC handler", () => {
  test("supports initialize, tools/list, analyze_alchemy_snippet, and explain_rule", () => {
    const init = handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize" });
    expect((init?.result as { serverInfo: { name: string } }).serverInfo.name).toBe("alchesec");

    const list = handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const tools = (list?.result as { tools: Array<{ name: string }> }).tools;
    expect(tools.map((t) => t.name)).toContain("analyze_alchemy_snippet");

    const analyze = handleMcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "analyze_alchemy_snippet", arguments: { code: SAMPLE, stage: "prod" } },
    });
    const text = (analyze?.result as { content: Array<{ text: string }> }).content[0]!.text;
    const parsed = JSON.parse(text) as { findings: Array<{ ruleId: string }> };
    expect(parsed.findings.some((f) => f.ruleId === "CF-R2-001")).toBe(true);

    const explain = handleMcpRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "explain_rule", arguments: { ruleId: "ALC-SEC-001" } },
    });
    const expText = (explain?.result as { content: Array<{ text: string }> }).content[0]!.text;
    expect(JSON.parse(expText).compliance.soc2).toContain("CC6.1");
  });
});
