import {
  ISO27001_CONTROLS,
  SOC2_CONTROLS,
  type ComplianceSummary,
} from "./compliance.ts";
import type { AlchesecConfig } from "./config-types.ts";
import { parseSeverity, SEVERITY_ORDER, type AlchemyGraph, type Severity } from "./ir.ts";
import {
  applyAuthenticatedEntrypointsToGraph,
  extractFileSuppressionsWithParser,
  findMatchingSuppression,
  type SourceParserFn,
} from "./portable.ts";
import type { Finding, SecurityRule, SuppressionRecord } from "./rule.ts";

export interface ScanSummary {
  total: number;
  active: number;
  suppressed: number;
  bySeverity: Record<Severity, number>;
  fixableCount: number;
  securityScore: number;
  /** Resources no rule looked at, because alchesec does not know their type. */
  coverage: {
    coveredResources: number;
    uncoveredResources: number;
    uncoveredTypes: Array<{ type: string; count: number }>;
  };
  compliance: {
    soc2: ComplianceSummary;
    iso27001: ComplianceSummary;
  };
}

export interface ScanResult {
  graph: AlchemyGraph;
  findings: Finding[];
  activeFindings: Finding[];
  suppressedFindings: Finding[];
  rulesEvaluated: SecurityRule[];
  summary: ScanSummary;
  durationMs: number;
  shouldFail: boolean;
}

function buildCoverageSummary(graph: AlchemyGraph): ScanSummary["coverage"] {
  const uncovered = graph.uncoveredResources ?? [];
  const counts = new Map<string, number>();
  for (const { type } of uncovered) counts.set(type, (counts.get(type) ?? 0) + 1);
  return {
    coveredResources: graph.resources.length,
    uncoveredResources: uncovered.length,
    uncoveredTypes: [...counts]
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count || a.type.localeCompare(b.type)),
  };
}

function buildComplianceSummary(
  framework: "soc2" | "iso27001",
  rules: SecurityRule[],
  activeFindings: Finding[],
): ComplianceSummary {
  const catalog = framework === "soc2" ? SOC2_CONTROLS : ISO27001_CONTROLS;
  const evaluatedControls = new Set<string>();
  const failedMap = new Map<string, { count: number; ruleIds: Set<string> }>();

  for (const rule of rules) {
    const controls = rule.compliance[framework] ?? [];
    for (const id of controls) {
      evaluatedControls.add(id);
    }
  }

  for (const finding of activeFindings) {
    const controls = finding.compliance[framework] ?? [];
    for (const id of controls) {
      evaluatedControls.add(id);
      const entry = failedMap.get(id) ?? { count: 0, ruleIds: new Set<string>() };
      entry.count++;
      entry.ruleIds.add(finding.ruleId);
      failedMap.set(id, entry);
    }
  }

  const allControls = [...evaluatedControls].sort();
  const controlsPassed = allControls.filter((id) => !failedMap.has(id));
  const controlsFailed = allControls
    .filter((id) => failedMap.has(id))
    .map((id) => {
      const entry = failedMap.get(id)!;
      return {
        controlId: id,
        title: catalog[id] ?? id,
        findingCount: entry.count,
        ruleIds: [...entry.ruleIds].sort(),
      };
    });

  const scorePercent =
    allControls.length === 0
      ? 100
      : Math.round((controlsPassed.length / allControls.length) * 100);

  return {
    framework,
    controlsEvaluated: allControls.length,
    controlsPassed,
    controlsFailed,
    scorePercent,
  };
}

function computeSecurityScore(bySeverity: Record<Severity, number>): number {
  const penalty =
    bySeverity.critical * 20 +
    bySeverity.high * 10 +
    bySeverity.medium * 4 +
    bySeverity.low * 1;
  return Math.max(0, 100 - penalty);
}

export function evaluateRulesWithParser(
  graph: AlchemyGraph,
  rules: SecurityRule[],
  parseFn: SourceParserFn,
  config: AlchesecConfig = {},
  startedAtMs: number = performance.now(),
): ScanResult {
  const failThreshold = parseSeverity(
    config.failOn ?? (config.preset === "strict" ? "medium" : "high"),
    "failOn",
  );
  const activeRules = rules.filter((rule) => {
    const override = config.rules?.[rule.id];
    if (override?.enabled === false) return false;
    if (config.providers && config.providers.length > 0) {
      if (rule.provider !== "alchemy" && !config.providers.includes(rule.provider)) {
        return false;
      }
    }
    if (
      config.preset === "soc2" &&
      (!rule.compliance.soc2 || rule.compliance.soc2.length === 0)
    ) {
      return false;
    }
    if (
      config.preset === "iso27001" &&
      (!rule.compliance.iso27001 || rule.compliance.iso27001.length === 0)
    ) {
      return false;
    }
    return true;
  });

  const suppressionsByFile = new Map<string, SuppressionRecord[]>();
  for (const [filePath, source] of Object.entries(graph.fileContents)) {
    if (/\.(ts|tsx|mts|js|mjs)$/.test(filePath)) {
      suppressionsByFile.set(
        filePath,
        extractFileSuppressionsWithParser(filePath, source, parseFn),
      );
    }
  }

  const { graph: evalGraph } = applyAuthenticatedEntrypointsToGraph(
    graph,
    config.authenticatedEntrypoints,
    config.stage,
  );

  const rawFindings: Finding[] = [];
  for (const rule of activeRules) {
    const override = config.rules?.[rule.id];
    const severityOverride =
      override?.severity === undefined
        ? undefined
        : parseSeverity(override.severity, `rules["${rule.id}"]`);
    const emitted = rule.evaluate(evalGraph, {
      stage: config.stage,
      options: override?.options,
    });
    for (const f of emitted) {
      const severity = severityOverride ?? f.severity;
      let suppressed: SuppressionRecord | undefined = f.suppressed;

      if (!suppressed && f.span) {
        const fileSupps = suppressionsByFile.get(f.span.filePath) ?? [];
        suppressed = findMatchingSuppression(
          fileSupps,
          f.span.filePath,
          f.ruleId,
          f.span.startLine,
        );
      }

      if (!suppressed && config.ignore) {
        const matched = config.ignore.find(
          (ig) =>
            ig.ruleId.toUpperCase() === f.ruleId.toUpperCase() &&
            (!ig.resourceId || ig.resourceId === f.resourceId) &&
            (!ig.file || f.span?.filePath.endsWith(ig.file)),
        );
        if (matched) {
          suppressed = {
            ruleId: matched.ruleId,
            reason: matched.reason,
            line: f.span?.startLine ?? 0,
            filePath: f.span?.filePath ?? "alchesec.config.ts",
          };
        }
      }

      rawFindings.push({ ...f, severity, suppressed });
    }
  }

  rawFindings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const ruleDiff = a.ruleId.localeCompare(b.ruleId);
    if (ruleDiff !== 0) return ruleDiff;
    const fileDiff = (a.span?.filePath ?? "").localeCompare(b.span?.filePath ?? "");
    if (fileDiff !== 0) return fileDiff;
    return (a.span?.startLine ?? 0) - (b.span?.startLine ?? 0);
  });

  const activeFindings = rawFindings.filter((f) => !f.suppressed);
  const suppressedFindings = rawFindings.filter((f) => Boolean(f.suppressed));

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of activeFindings) {
    bySeverity[f.severity]++;
  }

  const shouldFail = activeFindings.some(
    (f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failThreshold],
  );

  return {
    graph,
    findings: rawFindings,
    activeFindings,
    suppressedFindings,
    rulesEvaluated: activeRules,
    summary: {
      total: rawFindings.length,
      active: activeFindings.length,
      suppressed: suppressedFindings.length,
      bySeverity,
      fixableCount: activeFindings.filter((f) => Boolean(f.fix)).length,
      securityScore: computeSecurityScore(bySeverity),
      coverage: buildCoverageSummary(graph),
      compliance: {
        soc2: buildComplianceSummary("soc2", activeRules, activeFindings),
        iso27001: buildComplianceSummary("iso27001", activeRules, activeFindings),
      },
    },
    durationMs: Math.max(1, Math.round(performance.now() - startedAtMs)),
    shouldFail,
  };
}
