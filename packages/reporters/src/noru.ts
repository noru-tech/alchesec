import type { ScanResult } from "@alchesec/core/browser";
import { toRelativePath } from "./path-util.ts";

export function formatJson(result: ScanResult): string {
  return JSON.stringify(
    {
      tool: "alchesec",
      version: "0.4.0",
      alchemyVersion: result.graph.detectedVersion,
      durationMs: result.durationMs,
      shouldFail: result.shouldFail,
      summary: result.summary,
      planDiff: result.graph.planDiff,
      uncoveredResources: (result.graph.uncoveredResources ?? []).map((r) => ({
        ...r,
        source: r.source && {
          ...r.source,
          filePath: toRelativePath(result.graph.rootDir, r.source.filePath),
        },
      })),
      findings: result.findings.map((f) => ({
        ...f,
        span: f.span
          ? {
              ...f.span,
              filePath: toRelativePath(result.graph.rootDir, f.span.filePath),
            }
          : undefined,
      })),
    },
    null,
    2,
  );
}

/**
 * Compliance evidence bundle format optimized for Noru GRC ingestion and external auditors.
 */
export function formatNoruEvidence(result: ScanResult): string {
  return JSON.stringify(
    {
      schemaVersion: "1.0",
      evidenceType: "iac_security_scan",
      source: {
        tool: "alchesec",
        toolVersion: "0.4.0",
        framework: "alchemy",
        alchemyVersion: result.graph.detectedVersion,
      },
      generatedAt: new Date().toISOString(),
      posture: {
        securityScore: result.summary.securityScore,
        resourcesEvaluated: result.graph.resources.length,
        resourcesNotEvaluated: result.summary.coverage.uncoveredResources,
        resourceTypesNotEvaluated: result.summary.coverage.uncoveredTypes,
        rulesEvaluated: result.rulesEvaluated.length,
        activeFindings: result.summary.active,
        suppressedFindings: result.summary.suppressed,
        bySeverity: result.summary.bySeverity,
      },
      frameworks: result.summary.compliance,
      suppressionsWithRationale: result.suppressedFindings.map((f) => ({
        ruleId: f.ruleId,
        resourceId: f.resourceId,
        reason: f.suppressed?.reason ?? "",
        missingReason: f.suppressed?.missingReason ?? false,
        filePath: f.suppressed?.filePath
          ? toRelativePath(result.graph.rootDir, f.suppressed.filePath)
          : undefined,
        line: f.suppressed?.line,
      })),
      findings: result.activeFindings.map((f) => ({
        ruleId: f.ruleId,
        title: f.title,
        severity: f.severity,
        provider: f.provider,
        resourceId: f.resourceId,
        message: f.message,
        remediation: f.remediation,
        compliance: f.compliance,
        location: f.span
          ? {
              filePath: toRelativePath(result.graph.rootDir, f.span.filePath),
              line: f.span.startLine,
            }
          : undefined,
      })),
    },
    null,
    2,
  );
}
