import type {
  FormalActionMetadata,
  FormalInvariantMetadata,
  FormalModelKind,
  FormalVerifyMode,
  SynthesizedFormalModel,
  SynthesizeFormalOptions,
} from "./formal.ts";
import { synthesizeFormalModels } from "./formal.ts";
import type { AlchemyGraph } from "./ir.ts";

export interface FormalTraceStep {
  stepNumber: number;
  action?: string;
  actionMeta?: FormalActionMetadata;
  state: Record<string, string>;
}

export interface FormalModelCheckResult {
  kind: FormalModelKind;
  title: string;
  fileName: string;
  status:
    | "proved"
    | "violated"
    | "skipped-no-tla"
    | "error";
  tlaStatus?: string;
  distinctStates: number;
  generatedStates: number;
  depth: number;
  durationMs: number;
  violatedInvariant?: FormalInvariantMetadata;
  violatedInvariantName?: string;
  trace: FormalTraceStep[];
  errorMessage?: string;
  model: SynthesizedFormalModel;
}

export interface FormalVerificationReport {
  tlaAvailable: boolean;
  tlaVersionHint?: string;
  stage: string;
  models: FormalModelCheckResult[];
  allProved: boolean;
  totalViolations: number;
  totalDistinctStates: number;
  durationMs: number;
}

interface TlaModuleApi {
  compile: (opts: { source: string; fileName: string }) => Promise<{
    name: string;
    source: string;
    config: string;
    loadModule?: (name: string) => string | undefined;
  }>;
  check: (opts: {
    source: string;
    config: string;
    loadModule?: (name: string) => string | undefined;
    onPrint?: (line: string) => void;
  }) => Promise<{
    status: string;
    violation?: {
      name: string;
      trace?: Array<{
        action?: string;
        label?: string;
        state: Record<string, unknown>;
      }>;
    };
    failure?: { message?: string };
    generatedStates: number;
    distinctStates: number;
    depth: number;
  }>;
  formatValue: (value: unknown) => string;
}

async function loadOptionalTla(): Promise<TlaModuleApi | null> {
  try {
    // Dynamic specifier prevents bundlers (Bun/esbuild/Vite) from pulling 60 MB `tla` into the default CLI/browser bundle
    const pkg = "tla";
    const mod = (await import(pkg)) as Partial<TlaModuleApi>;
    if (typeof mod.compile === "function" && typeof mod.check === "function" && typeof mod.formatValue === "function") {
      return mod as TlaModuleApi;
    }
    return null;
  } catch {
    return null;
  }
}

export async function runFormalVerification(
  graph: AlchemyGraph,
  options: SynthesizeFormalOptions & { execute?: boolean } = {},
): Promise<FormalVerificationReport> {
  const started = performance.now();
  const models = synthesizeFormalModels(graph, options);
  const execute = options.execute !== false;
  const tla = execute ? await loadOptionalTla() : null;

  const results: FormalModelCheckResult[] = [];

  for (const model of models) {
    const modelStarted = performance.now();

    if (!tla) {
      results.push({
        kind: model.kind,
        title: model.title,
        fileName: model.fileName,
        status: "skipped-no-tla",
        distinctStates: 0,
        generatedStates: 0,
        depth: 0,
        durationMs: Math.round(performance.now() - modelStarted),
        trace: [],
        model,
      });
      continue;
    }

    try {
      const compiled = await tla.compile({
        source: model.tlaTsSource,
        fileName: model.fileName,
      });
      const checkRes = await tla.check({
        ...compiled,
        onPrint: () => {},
      });

      const trace: FormalTraceStep[] = (checkRes.violation?.trace ?? []).map(
        (step, idx) => {
          const formattedState: Record<string, string> = {};
          for (const [k, v] of Object.entries(step.state ?? {})) {
            if (k.startsWith("__") || k === "pc") continue;
            formattedState[k] = tla.formatValue(v);
          }
          return {
            stepNumber: idx + 1,
            action: step.action,
            actionMeta: step.action ? model.actions[step.action] : undefined,
            state: formattedState,
          };
        },
      );

      if (checkRes.status === "success") {
        results.push({
          kind: model.kind,
          title: model.title,
          fileName: model.fileName,
          status: "proved",
          tlaStatus: checkRes.status,
          distinctStates: checkRes.distinctStates,
          generatedStates: checkRes.generatedStates,
          depth: checkRes.depth,
          durationMs: Math.round(performance.now() - modelStarted),
          trace: [],
          model,
        });
      } else if (checkRes.violation) {
        const violatedName = checkRes.violation.name;
        results.push({
          kind: model.kind,
          title: model.title,
          fileName: model.fileName,
          status: "violated",
          tlaStatus: checkRes.status,
          distinctStates: checkRes.distinctStates,
          generatedStates: checkRes.generatedStates,
          depth: checkRes.depth,
          durationMs: Math.round(performance.now() - modelStarted),
          violatedInvariantName: violatedName,
          violatedInvariant: model.invariants[violatedName],
          trace,
          model,
        });
      } else {
        results.push({
          kind: model.kind,
          title: model.title,
          fileName: model.fileName,
          status: "error",
          tlaStatus: checkRes.status,
          distinctStates: checkRes.distinctStates,
          generatedStates: checkRes.generatedStates,
          depth: checkRes.depth,
          durationMs: Math.round(performance.now() - modelStarted),
          trace,
          errorMessage: checkRes.failure?.message ?? `TLA-ts returned status "${checkRes.status}"`,
          model,
        });
      }
    } catch (err) {
      results.push({
        kind: model.kind,
        title: model.title,
        fileName: model.fileName,
        status: "error",
        distinctStates: 0,
        generatedStates: 0,
        depth: 0,
        durationMs: Math.round(performance.now() - modelStarted),
        trace: [],
        errorMessage: err instanceof Error ? err.message : String(err),
        model,
      });
    }
  }

  const totalViolations = results.filter((r) => r.status === "violated").length;
  const totalDistinctStates = results.reduce((sum, r) => sum + r.distinctStates, 0);
  const allProved =
    results.length > 0 && results.every((r) => r.status === "proved");

  return {
    tlaAvailable: Boolean(tla),
    stage: models[0]?.stage ?? options.stage ?? "prod",
    models: results,
    allProved,
    totalViolations,
    totalDistinctStates,
    durationMs: Math.round(performance.now() - started),
  };
}

export function formatFormalVerificationPretty(
  report: FormalVerificationReport,
  options: { color?: boolean } = {},
): string {
  const c = options.color !== false;
  const bold = (s: string) => (c ? `\x1b[1m${s}\x1b[0m` : s);
  const dim = (s: string) => (c ? `\x1b[2m${s}\x1b[0m` : s);
  const red = (s: string) => (c ? `\x1b[31m${s}\x1b[0m` : s);
  const green = (s: string) => (c ? `\x1b[32m${s}\x1b[0m` : s);
  const yellow = (s: string) => (c ? `\x1b[33m${s}\x1b[0m` : s);
  const cyan = (s: string) => (c ? `\x1b[36m${s}\x1b[0m` : s);

  const out: string[] = [
    `${bold("alchesec verify")} ${dim(`· TLA-ts formal model checking · stage=${report.stage} · ${report.durationMs}ms`)}`,
    "",
  ];

  if (!report.tlaAvailable) {
    out.push(
      yellow("  Optional peer package `tla` is not installed in this environment."),
      dim("  Formal .tla.ts models were synthesized without executing TLC."),
      "",
      `  To run exhaustive model checking locally:`,
      `    ${cyan("bun add -d tla")}  ${dim("or")}  ${cyan("npm install tla --save-dev")}`,
      `    ${cyan("alchesec verify .")}`,
      "",
      `  Or export the generated .tla.ts specs and check them with npx:`,
      `    ${cyan("alchesec verify . --emit-tla ./tla-models")}`,
      `    ${cyan("npx tla ./tla-models/alchemy-attack-path.tla.ts")}`,
      "",
    );
  }

  for (const m of report.models) {
    const badge =
      m.status === "proved"
        ? green("PROVED")
        : m.status === "violated"
          ? red("VIOLATED")
          : m.status === "skipped-no-tla"
            ? yellow("SYNTHESIZED")
            : red("ERROR");

    out.push(
      `${badge}  ${bold(m.title)} ${dim(`(${m.fileName})`)}`,
    );

    if (m.status === "proved") {
      const invNames = Object.keys(m.model.invariants).join(", ");
      const authNotes = m.model.assumptions.filter((a) =>
        a.startsWith("Authenticated entrypoint ("),
      );
      out.push(
        dim(
          `  Explored ${m.distinctStates} distinct state(s) (${m.generatedStates} generated, depth ${m.depth}) in ${m.durationMs}ms.`,
        ),
        dim(`  Invariants verified: ${invNames}`),
        ...authNotes.map((note) => dim(`  Assumed: ${note}`)),
        "",
      );
    } else if (m.status === "violated") {
      const inv = m.violatedInvariant;
      out.push(
        `  ${red("Invariant:")} ${bold(m.violatedInvariantName ?? "unknown")}${inv ? ` — ${inv.title}` : ""}`,
        dim(
          `  Counterexample found after exploring ${m.distinctStates} distinct state(s) (depth ${m.depth}) in ${m.durationMs}ms:`,
        ),
      );
      for (const step of m.trace) {
        if (!step.action) {
          out.push(`    ${dim(`State ${step.stepNumber}:`)} Initial state`);
        } else {
          const loc =
            step.actionMeta?.filePath && step.actionMeta?.line
              ? dim(` (${step.actionMeta.filePath}:${step.actionMeta.line})`)
              : "";
          out.push(
            `    ${cyan(`State ${step.stepNumber}:`)} ${bold(step.action)}${loc}`,
          );
          if (step.actionMeta?.summary) {
            out.push(`      ${step.actionMeta.summary}`);
          }
        }
        const stateSummary = Object.entries(step.state)
          .map(([k, v]) => `${k}=${v}`)
          .join("  ");
        if (stateSummary) {
          out.push(`      ${dim(stateSummary)}`);
        }
      }
      if (inv?.remediation) {
        out.push(`  ${green("Fix:")} ${inv.remediation}`);
      }
      if (inv?.compliance) {
        const tags = [
          ...(inv.compliance.soc2 ?? []).map((t) => `SOC2 ${t}`),
          ...(inv.compliance.iso27001 ?? []).map((t) => `ISO ${t}`),
          ...(inv.compliance.cwe ?? []),
        ];
        if (tags.length > 0) {
          out.push(`  ${dim(`Compliance: ${tags.join(" · ")}`)}`);
        }
      }
      out.push("");
    } else if (m.status === "skipped-no-tla") {
      out.push(
        dim(
          `  Synthesized ${m.model.modeledResources.length} resource(s), ${Object.keys(m.model.actions).length} action(s), ${Object.keys(m.model.invariants).length} invariant(s).`,
        ),
        "",
      );
    } else if (m.errorMessage) {
      out.push(`  ${red(m.errorMessage)}`, "");
    }
  }

  return out.join("\n").trimEnd();
}

export function formatFormalVerificationMarkdown(
  report: FormalVerificationReport,
): string {
  const lines: string[] = [
    `## Alchesec Formal Verification (TLA-ts)`,
    "",
    `- **Stage:** \`${report.stage}\``,
    `- **Engine:** ${report.tlaAvailable ? `TLA-ts (${report.totalDistinctStates} distinct states explored in ${report.durationMs}ms)` : "Synthesized only (`tla` not installed)"}`,
    `- **Result:** ${!report.tlaAvailable ? "Synthesized" : report.allProved ? "All invariants proved" : `${report.totalViolations} invariant violation(s) found`}`,
    "",
  ];

  for (const m of report.models) {
    const icon =
      m.status === "proved"
        ? "✅"
        : m.status === "violated"
          ? "❌"
          : "⚠️";
    lines.push(`### ${icon} ${m.title} (\`${m.fileName}\`)`, "");
    if (m.status === "proved") {
      lines.push(
        `Verified across **${m.distinctStates} distinct states** (depth ${m.depth}, ${m.durationMs}ms).`,
      );
      const authNotes = m.model.assumptions.filter((a) =>
        a.startsWith("Authenticated entrypoint ("),
      );
      for (const note of authNotes) {
        lines.push(`- _${note}_`);
      }
      lines.push("");
    } else if (m.status === "violated") {
      lines.push(
        `- **Violated invariant:** \`${m.violatedInvariantName}\` — ${m.violatedInvariant?.title ?? ""}`,
        `- **Counterexample trace (${m.trace.length} states):**`,
      );
      for (const step of m.trace) {
        if (!step.action) {
          lines.push(`  1. **Initial state**`);
        } else {
          lines.push(
            `  ${step.stepNumber}. \`${step.action}\` — ${step.actionMeta?.summary ?? ""}`,
          );
        }
      }
      if (m.violatedInvariant?.remediation) {
        lines.push(`- **Remediation:** ${m.violatedInvariant.remediation}`);
      }
      lines.push("");
    }
  }

  return lines.join("\n");
}

export type { FormalVerifyMode };
