import type { ScanResult, Severity } from "@alchesec/core/browser";
import { toRelativePath } from "./path-util.ts";

function toSarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

function toSecuritySeverityScore(sev: Severity): string {
  switch (sev) {
    case "critical":
      return "9.5";
    case "high":
      return "7.8";
    case "medium":
      return "5.3";
    case "low":
      return "2.5";
    case "info":
      return "1.0";
  }
}

export function formatSarif(result: ScanResult): string {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "alchesec",
            version: "0.2.0",
            informationUri: "https://github.com/noru-tech/alchesec",
            rules: result.rulesEvaluated.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              helpUri: `https://github.com/noru-tech/alchesec/blob/main/docs/rules/${r.id.toLowerCase()}.md`,
              defaultConfiguration: {
                level: toSarifLevel(r.severity),
              },
              properties: {
                tags: [
                  "security",
                  "alchemy",
                  r.provider,
                  ...(r.compliance.soc2?.map((c) => `SOC2-${c}`) ?? []),
                  ...(r.compliance.iso27001?.map((c) => `ISO27001-${c}`) ?? []),
                  ...(r.compliance.cwe ?? []),
                ],
                "security-severity": toSecuritySeverityScore(r.severity),
              },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          locations: f.span
            ? [
                {
                  physicalLocation: {
                    artifactLocation: {
                      uri: toRelativePath(result.graph.rootDir, f.span.filePath),
                    },
                    region: {
                      startLine: f.span.startLine,
                      startColumn: f.span.startColumn,
                      endLine: f.span.endLine,
                      endColumn: f.span.endColumn,
                    },
                  },
                },
              ]
            : [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "alchemy.run.ts" },
                    region: { startLine: 1, startColumn: 1 },
                  },
                },
              ],
          suppressions: f.suppressed
            ? [
                {
                  kind: "inSource",
                  justification: f.suppressed.reason,
                },
              ]
            : undefined,
          properties: {
            provider: f.provider,
            resourceId: f.resourceId,
            compliance: f.compliance,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
