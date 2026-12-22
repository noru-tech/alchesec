import type { Finding, ScanResult, Severity } from "@alchesec/core/browser";
import { describeUncovered } from "./coverage.ts";
import { toRelativePath } from "./path-util.ts";

export interface PrettyReporterOptions {
  color?: boolean;
  showCompliance?: boolean;
}

function ansi(enabled: boolean, code: string, text: string): string {
  if (!enabled) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

function severityBadge(enabled: boolean, sev: Severity): string {
  const label = sev.toUpperCase().padEnd(8);
  switch (sev) {
    case "critical":
      return ansi(enabled, "1;37;41", ` ${label} `);
    case "high":
      return ansi(enabled, "1;31", ` ${label} `);
    case "medium":
      return ansi(enabled, "1;33", ` ${label} `);
    case "low":
      return ansi(enabled, "1;36", ` ${label} `);
    case "info":
      return ansi(enabled, "2", ` ${label} `);
  }
}

function renderCodeFrame(
  finding: Finding,
  fileContents: Record<string, string>,
  color: boolean,
): string[] {
  if (!finding.span) return [];
  const src = fileContents[finding.span.filePath];
  if (!src) return [];
  const lines = src.split(/\r?\n/);
  const lineIdx = finding.span.startLine - 1;
  const targetLine = lines[lineIdx];
  if (targetLine === undefined) return [];

  const lineNum = String(finding.span.startLine).padStart(4);
  const caretPad = " ".repeat(Math.max(0, finding.span.startColumn - 1));
  const caretLen = Math.max(
    1,
    finding.span.startLine === finding.span.endLine
      ? Math.min(40, finding.span.endColumn - finding.span.startColumn)
      : Math.min(24, targetLine.trim().length || 1),
  );

  return [
    ansi(color, "2", `    ${" ".repeat(4)} |`),
    `    ${ansi(color, "36", lineNum)} ${ansi(color, "2", "|")} ${targetLine}`,
    `    ${" ".repeat(4)} ${ansi(color, "2", "|")} ${caretPad}${ansi(color, "1;31", "^".repeat(caretLen))}`,
  ];
}

export function formatPretty(
  result: ScanResult,
  options: PrettyReporterOptions = {},
): string {
  const color = options.color ?? (!process.env.NO_COLOR && process.stdout.isTTY !== false);
  const lines: string[] = [];

  lines.push("");
  lines.push(
    `${ansi(color, "1;35", "alchesec")} ${ansi(color, "2", `v0.4.0 · Alchemy ${result.graph.detectedVersion} · ${result.graph.filesScanned.length} file(s) · ${result.graph.resources.length} resource(s) · ${result.durationMs}ms`)}`,
  );
  lines.push("");

  if (result.activeFindings.length === 0) {
    lines.push(ansi(color, "1;32", "  ✓ No active security findings detected."));
  } else {
    for (const f of result.activeFindings) {
      const loc = f.span
        ? `${toRelativePath(result.graph.rootDir, f.span.filePath)}:${f.span.startLine}:${f.span.startColumn}`
        : f.resourceId ?? "project";

      const compTags: string[] = [];
      if (f.compliance.soc2?.length) compTags.push(`SOC2:${f.compliance.soc2.join(",")}`);
      if (f.compliance.iso27001?.length) compTags.push(`ISO:${f.compliance.iso27001.join(",")}`);
      const fixTag = f.fix ? ansi(color, "32", f.fix.safe ? " [autofix]" : " [fix]") : "";

      lines.push(
        `  ${severityBadge(color, f.severity)} ${ansi(color, "1", f.ruleId)} ${f.title}${fixTag}`,
      );
      lines.push(`    ${ansi(color, "2", "at")} ${ansi(color, "4", loc)}${compTags.length ? ansi(color, "2", `  (${compTags.join(" · ")})`) : ""}`);
      lines.push(`    ${f.message}`);
      lines.push(...renderCodeFrame(f, result.graph.fileContents, color));
      lines.push(`    ${ansi(color, "33", "fix:")} ${f.remediation}`);
      lines.push("");
    }
  }

  // Blast radius summary if diff was run
  if (result.graph.planDiff) {
    const diff = result.graph.planDiff;
    lines.push(
      `  ${ansi(color, "1", "Blast Radius:")} ${diff.blastRadius.toUpperCase()} (${diff.changes.length} resource change(s), ${diff.privilegeEscalations.length} privilege escalation(s), ${diff.newlyPublicResources.length} newly public)`,
    );
  }

  // Summary bar
  const s = result.summary;
  lines.push(ansi(color, "2", "  ─────────────────────────────────────────────────────────────────"));
  lines.push(
    `  ${ansi(color, "1", "Summary:")} ${ansi(color, "1;31", `${s.bySeverity.critical} critical`)} · ${ansi(color, "31", `${s.bySeverity.high} high`)} · ${ansi(color, "33", `${s.bySeverity.medium} medium`)} · ${ansi(color, "36", `${s.bySeverity.low} low`)} ${ansi(color, "2", `(${s.suppressed} suppressed)`)}`,
  );
  lines.push(
    `  ${ansi(color, "1", "Posture:")} Security Score ${ansi(color, s.securityScore >= 80 ? "1;32" : s.securityScore >= 50 ? "1;33" : "1;31", `${s.securityScore}/100`)} · SOC 2 ${s.compliance.soc2.scorePercent}% · ISO 27001 ${s.compliance.iso27001.scorePercent}%`,
  );

  const uncovered = describeUncovered(s);
  if (uncovered) {
    lines.push(`  ${ansi(color, "1", "Coverage:")} ${ansi(color, "33", uncovered)}`);
  }

  if (s.fixableCount > 0) {
    lines.push(
      `  ${ansi(color, "32", `Tip: ${s.fixableCount} finding(s) can be hardened automatically. Run with --fix-dry-run or --fix.`)}`,
    );
  }

  if (options.showCompliance) {
    lines.push("");
    lines.push(ansi(color, "1", "  Compliance Gaps:"));
    for (const fw of [s.compliance.soc2, s.compliance.iso27001]) {
      lines.push(`    ${fw.framework.toUpperCase()} (${fw.scorePercent}% — ${fw.controlsPassed.length}/${fw.controlsEvaluated} controls passing):`);
      for (const failed of fw.controlsFailed) {
        lines.push(`      ✗ ${failed.controlId} ${failed.title} [${failed.ruleIds.join(", ")}]`);
      }
    }
  }

  lines.push("");
  return lines.join("\n");
}
