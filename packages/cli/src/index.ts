import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import {
  analyzeAlchemyProject,
  analyzeSources,
  isDiscoverableSourcePath,
} from "@alchesec/analyzer-ast";
import {
  compareGraphs,
  computeStateVsAstDiff,
  enrichGraphWithState,
  InvalidPlanError,
  parseAlchemyPlanOutput,
} from "@alchesec/analyzer-state";
import {
  applyAutofixes,
  evaluateRules,
  formatFormalVerificationMarkdown,
  formatFormalVerificationPretty,
  InvalidInputError,
  InvalidSeverityError,
  loadConfig,
  parseSeverity,
  runFormalVerification,
  type AlchesecConfig,
  type AuthenticatedEntrypointConfig,
  type FormalVerifyMode,
  type PresetName,
  type ScanResult,
  type Severity,
} from "@alchesec/core";
import { startMcpStdioServer } from "@alchesec/mcp";
import {
  formatJson,
  formatMarkdownPrComment,
  formatNoruEvidence,
  formatPretty,
  formatSarif,
} from "@alchesec/reporters";
import { ALL_RULES, getRuleById } from "@alchesec/rules";

export type OutputFormat = "pretty" | "sarif" | "json" | "markdown" | "noru";

export interface CliOptions {
  command:
    | "scan"
    | "diff"
    | "verify"
    | "rules"
    | "init"
    | "mcp"
    | "analyze-plan"
    | "help"
    | "version";
  target: string;
  format: OutputFormat;
  deep: boolean;
  fix: boolean;
  fixDryRun: boolean;
  includeUnsafe: boolean;
  failOn?: Severity;
  preset?: PresetName;
  stage?: string;
  baseRef?: string;
  outputFile?: string;
  showCompliance: boolean;
  noColor: boolean;
  formalModel: FormalVerifyMode;
  emitTla?: string;
  noExec: boolean;
  authenticated: string[];
}

export function parseCliArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {
    command: "scan",
    target: ".",
    format: "pretty",
    deep: false,
    fix: false,
    fixDryRun: false,
    includeUnsafe: false,
    showCompliance: false,
    noColor: false,
    formalModel: "all",
    noExec: false,
    authenticated: [],
  };

  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "-h" || arg === "--help") {
      opts.command = "help";
      return opts;
    }
    if (arg === "-v" || arg === "--version") {
      opts.command = "version";
      return opts;
    }
    if (arg === "--deep") opts.deep = true;
    else if (arg === "--fix") opts.fix = true;
    else if (arg === "--fix-dry-run") opts.fixDryRun = true;
    else if (arg === "--unsafe-fixes") opts.includeUnsafe = true;
    else if (arg === "--compliance") opts.showCompliance = true;
    else if (arg === "--no-color") opts.noColor = true;
    else if (arg === "--no-exec") opts.noExec = true;
    else if (arg === "--model") {
      const m = argv[++i];
      if (m === "attack-path" || m === "iam-escalation" || m === "lifecycle" || m === "all") {
        opts.formalModel = m;
      }
    } else if (arg === "--emit-tla") {
      const next = argv[i + 1];
      if (next && !next.startsWith("-")) {
        opts.emitTla = argv[++i];
      } else {
        opts.emitTla = ".alchesec-tla";
      }
    } else if (arg === "--format" || arg === "-f") {
      opts.format = (argv[++i] ?? "pretty") as OutputFormat;
    } else if (arg === "--fail-on") {
      opts.failOn = parseSeverity(argv[++i], "--fail-on");
    } else if (arg.startsWith("--fail-on=")) {
      opts.failOn = parseSeverity(arg.slice("--fail-on=".length), "--fail-on");
    } else if (arg === "--preset") {
      opts.preset = argv[++i] as PresetName;
    } else if (arg === "--stage") {
      opts.stage = argv[++i];
    } else if (arg === "--authenticated") {
      const val = argv[++i];
      if (val) opts.authenticated.push(val);
    } else if (arg === "--base") {
      opts.baseRef = argv[++i];
    } else if (arg === "--output" || arg === "-o") {
      opts.outputFile = argv[++i];
    } else if (!arg.startsWith("-")) {
      positionals.push(arg);
    }
  }

  const first = positionals[0];
  if (
    first === "scan" ||
    first === "diff" ||
    first === "verify" ||
    first === "rules" ||
    first === "init" ||
    first === "mcp" ||
    first === "analyze-plan"
  ) {
    opts.command = first;
    opts.target = positionals[1] ?? (first === "rules" ? "" : ".");
  } else if (first) {
    opts.command = "scan";
    opts.target = first;
  }

  return opts;
}

function renderReport(result: ScanResult, opts: CliOptions): string {
  switch (opts.format) {
    case "sarif":
      return formatSarif(result);
    case "json":
      return formatJson(result);
    case "markdown":
      return formatMarkdownPrComment(result);
    case "noru":
      return formatNoruEvidence(result);
    case "pretty":
    default:
      return formatPretty(result, {
        color: !opts.noColor,
        showCompliance: opts.showCompliance,
      });
  }
}

function emitOutput(text: string, outputFile?: string): void {
  if (outputFile) {
    const resolved = resolve(outputFile);
    mkdirSync(dirname(resolved), { recursive: true });
    writeFileSync(resolved, text, "utf8");
  } else {
    process.stdout.write(`${text}\n`);
  }
}

function mergeAuthenticatedEntrypoints(
  fromConfig: AuthenticatedEntrypointConfig[] | undefined,
  fromCli: string[],
): AuthenticatedEntrypointConfig[] | undefined {
  const merged: AuthenticatedEntrypointConfig[] = [
    ...(fromConfig ?? []),
    ...fromCli.flatMap((item) =>
      item
        .split(",")
        .map((id) => id.trim())
        .filter(Boolean)
        .map((resourceId) => ({
          resourceId,
          reason: "Declared via --authenticated CLI flag",
        })),
    ),
  ];
  return merged.length > 0 ? merged : undefined;
}

async function loadMergedConfig(opts: CliOptions, rootDir: string): Promise<AlchesecConfig> {
  const fileConfig = await loadConfig(rootDir);
  return {
    ...fileConfig,
    deep: opts.deep || fileConfig.deep,
    failOn: opts.failOn ?? fileConfig.failOn,
    preset: opts.preset ?? fileConfig.preset,
    stage: opts.stage ?? fileConfig.stage,
    authenticatedEntrypoints: mergeAuthenticatedEntrypoints(
      fileConfig.authenticatedEntrypoints,
      opts.authenticated,
    ),
  };
}

export async function runScan(opts: CliOptions): Promise<{ exitCode: number; result: ScanResult }> {
  const started = performance.now();
  const rootDir = resolve(opts.target || ".");
  const mergedConfig = await loadMergedConfig(opts, rootDir);

  const graph = analyzeAlchemyProject(rootDir, mergedConfig);
  enrichGraphWithState(graph);
  if (graph.stateContext.stateResources.length > 0) {
    graph.planDiff = computeStateVsAstDiff(graph, { stage: mergedConfig.stage });
  }

  const result = evaluateRules(graph, ALL_RULES, mergedConfig, started);

  if (opts.fix || opts.fixDryRun) {
    const fixRes = applyAutofixes(result.activeFindings, graph.fileContents, {
      dryRun: opts.fixDryRun,
      includeUnsafe: opts.includeUnsafe,
    });
    const modeLabel = opts.fixDryRun ? "Dry-run" : "Applied";
    process.stderr.write(
      `[alchesec] ${modeLabel} ${fixRes.totalFixesApplied} hardening fix(es) across ${fixRes.appliedFiles.length} file(s).\n`,
    );
  }

  emitOutput(renderReport(result, opts), opts.outputFile);
  return { exitCode: result.shouldFail ? 1 : 0, result };
}

async function readAllStdin(): Promise<string> {
  process.stdin.setEncoding("utf8");
  let out = "";
  for await (const chunk of process.stdin) {
    out += typeof chunk === "string" ? chunk : chunk.toString("utf8");
  }
  return out;
}

/** Analyzes `rootDir` as it was at `baseRef`, selecting files the same way as a scan of the working tree. */
function loadGitRefGraph(rootDir: string, baseRef: string, config: AlchesecConfig) {
  const targetIsFile = statSync(rootDir).isFile();
  const cwd = targetIsFile ? dirname(rootDir) : rootDir;
  const git = (args: string[], input?: string) => {
    const proc = spawnSync("git", args, { cwd, input, maxBuffer: 1024 ** 3 });
    if (proc.status !== 0) {
      const reason = proc.error?.message ?? proc.stderr.toString("utf8").trim();
      throw new InvalidInputError(`Unable to read git ref "${baseRef}": ${reason}`);
    }
    return proc.stdout;
  };

  // Lists paths relative to `cwd`, which may be a subfolder of the repository.
  const entries = git(["ls-tree", "-r", "-z", "--end-of-options", baseRef])
    .toString("utf8")
    .split("\0")
    .flatMap((line) => {
      const [, type, oid, path] = /^\d+ (\w+) (\w+)\t([\s\S]+)$/.exec(line) ?? [];
      if (type !== "blob" || !oid || !path) return [];
      const selected = targetIsFile ? path === basename(rootDir) : isDiscoverableSourcePath(path);
      return selected ? [{ oid, filePath: resolve(cwd, path) }] : [];
    });

  // Output per object: "<oid> blob <size>\n<content>\n"
  const blobs = entries.length
    ? git(["cat-file", "--batch"], entries.map((e) => `${e.oid}\n`).join(""))
    : Buffer.alloc(0);
  let offset = 0;
  const sources = entries.map(({ filePath }) => {
    const start = blobs.indexOf(10, offset) + 1;
    const end = start + Number(blobs.toString("utf8", offset, start).trim().split(" ")[2]);
    offset = end + 1;
    return { filePath, read: () => blobs.toString("utf8", start, end) };
  });
  return analyzeSources(rootDir, sources, config);
}

/** Exit codes: 0 = pass, 1 = findings at or above the threshold, 2 = usage/configuration error. */
export async function runCli(argv: string[]): Promise<number> {
  try {
    return await runCommand(argv);
  } catch (err) {
    const isUserError = [InvalidInputError, InvalidSeverityError, InvalidPlanError].some(
      (type) => err instanceof type,
    );
    if (!isUserError || !(err instanceof Error)) throw err;
    process.stderr.write(`[alchesec] ${err.message}\n`);
    return 2;
  }
}

async function runCommand(argv: string[]): Promise<number> {
  const opts = parseCliArgs(argv);

  if (opts.command === "version") {
    process.stdout.write("alchesec 0.4.0\n");
    return 0;
  }

  if (opts.command === "help") {
    process.stdout.write(`
alchesec — Security Scanner, Blast-Radius Analyzer, Effect Guardrail & MCP Server for Alchemy

Usage:
  alchesec [path] [options]                 Scan an Alchemy project (default command)
  alchesec scan [path] [options]            Scan TS stack + .alchemy/state
  alchesec verify [path] [options]          Formally verify attack paths & deploy safety with TLA-ts
  alchesec diff [path] [--base origin/main] Compute blast-radius & privilege escalation diff
  alchesec analyze-plan                     Analyze piped \`alchemy plan\` output from stdin
  alchesec rules [rule-id]                  List all 78 rules or inspect one rule in detail
  alchesec init [path]                      Generate alchesec.config.ts
  alchesec mcp                              Start stdio MCP server for AI coding agents

Options:
  -f, --format <pretty|sarif|json|markdown|noru>  Output format (default: pretty)
  --deep                                          Enable Tier 2 TS compiler cross-file binding audit
  --preset <default|strict|soc2|iso27001>         Compliance / severity preset
  --stage <prod|staging|dev>                      Override inferred Alchemy stage
  --fail-on <critical|high|medium|low>            Exit 1 at or above severity (default: high)
  --compliance                                    Print detailed SOC 2 & ISO 27001 control table
  --fix / --fix-dry-run                           Auto-harden safe findings in place (or preview)
  --model <attack-path|iam-escalation|lifecycle|all>  Formal model(s) for \`verify\` (default: all)
  --authenticated <id1,id2>                       Declare app-layer authenticated entrypoints
  --emit-tla [dir|-]                              Write synthesized .tla.ts model(s) to dir or stdout
  --no-exec                                       Synthesize .tla.ts without running TLA-ts checker
  -o, --output <file>                             Write report to file
  --no-color                                      Disable ANSI colors
`);
    return 0;
  }

  if (opts.command === "mcp") {
    await startMcpStdioServer();
    return 0;
  }

  if (opts.command === "rules") {
    if (opts.target) {
      const rule = getRuleById(opts.target);
      if (!rule) {
        process.stderr.write(`Unknown rule ID: ${opts.target}\n`);
        return 1;
      }
      process.stdout.write(
        [
          `${rule.id} — ${rule.title}`,
          `Severity:   ${rule.severity.toUpperCase()}`,
          `Provider:   ${rule.provider}`,
          `SOC 2:      ${rule.compliance.soc2?.join(", ") ?? "—"}`,
          `ISO 27001:  ${rule.compliance.iso27001?.join(", ") ?? "—"}`,
          `CWE:        ${rule.compliance.cwe?.join(", ") ?? "—"}`,
          ``,
          rule.description,
          rule.vulnerableExample ? `\nVulnerable:\n  ${rule.vulnerableExample}` : "",
          rule.hardenedExample ? `\nHardened:\n  ${rule.hardenedExample}` : "",
          "",
        ].join("\n"),
      );
      return 0;
    }

    for (const r of ALL_RULES) {
      process.stdout.write(
        `${r.id.padEnd(15)} ${r.severity.toUpperCase().padEnd(9)} ${r.provider.padEnd(11)} ${r.title}\n`,
      );
    }
    return 0;
  }

  if (opts.command === "init") {
    const dir = resolve(opts.target || ".");
    const cfgPath = resolve(dir, "alchesec.config.ts");
    if (existsSync(cfgPath)) {
      process.stderr.write(`Config already exists at ${cfgPath}\n`);
      return 1;
    }
    writeFileSync(
      cfgPath,
      `export default {
  preset: "soc2",
  failOn: "high",
  deep: true,
  // authenticatedEntrypoints: [
  //   { resourceId: "ServiceApi", reason: "Clerk JWT + API key middleware in apps/api" }
  // ],
  // ignore: [
  //   { ruleId: "CF-R2-001", resourceId: "MarketingAssets", reason: "Public marketing images" }
  // ],
};
`,
      "utf8",
    );
    process.stdout.write(`Created ${cfgPath}\n`);
    return 0;
  }

  if (opts.command === "verify") {
    const rootDir = resolve(opts.target || ".");
    const fileConfig = await loadConfig(rootDir);
    const graph = analyzeAlchemyProject(rootDir, {
      ...fileConfig,
      deep: opts.deep || fileConfig.deep,
      stage: opts.stage ?? fileConfig.stage,
    });
    enrichGraphWithState(graph);

    const report = await runFormalVerification(graph, {
      mode: opts.formalModel,
      stage: opts.stage ?? fileConfig.stage,
      authenticatedEntrypoints: mergeAuthenticatedEntrypoints(
        fileConfig.authenticatedEntrypoints,
        opts.authenticated,
      ),
      execute: !opts.noExec,
    });

    if (opts.emitTla) {
      if (opts.emitTla === "-") {
        const combined = report.models
          .map((m) => `// ===== ${m.fileName} =====\n${m.model.tlaTsSource}`)
          .join("\n");
        emitOutput(combined, opts.outputFile);
        return 0;
      }
      const emitDir = resolve(opts.emitTla);
      mkdirSync(emitDir, { recursive: true });
      for (const m of report.models) {
        writeFileSync(resolve(emitDir, m.fileName), m.model.tlaTsSource, "utf8");
      }
      process.stderr.write(
        `[alchesec] Wrote ${report.models.length} TLA-ts model(s) to ${emitDir}\n`,
      );
    }

    const rendered =
      opts.format === "json"
        ? JSON.stringify(report, null, 2)
        : opts.format === "markdown"
          ? formatFormalVerificationMarkdown(report)
          : formatFormalVerificationPretty(report, { color: !opts.noColor });

    emitOutput(rendered, opts.outputFile);

    if (opts.noExec) return 0;
    if (!report.tlaAvailable) return 2;
    if (report.totalViolations > 0 || report.models.some((m) => m.status === "error")) {
      return 1;
    }
    return 0;
  }

  if (opts.command === "diff") {
    const started = performance.now();
    const rootDir = resolve(opts.target || ".");
    const config = await loadMergedConfig(opts, rootDir);
    const headGraph = analyzeAlchemyProject(rootDir, { ...config, deep: true });
    enrichGraphWithState(headGraph);

    if (opts.baseRef) {
      const baseGraph = loadGitRefGraph(rootDir, opts.baseRef, config);
      headGraph.planDiff = compareGraphs(baseGraph, headGraph);
    } else {
      headGraph.planDiff = computeStateVsAstDiff(headGraph, { stage: config.stage });
    }

    const result = evaluateRules(headGraph, ALL_RULES, { ...config, deep: true }, started);
    emitOutput(renderReport(result, opts), opts.outputFile);
    return result.shouldFail ? 1 : 0;
  }

  if (opts.command === "analyze-plan") {
    const started = performance.now();
    const stdinText = await readAllStdin();
    const rootDir = resolve(opts.target || ".");
    const config = await loadMergedConfig(opts, rootDir);
    const graph = analyzeAlchemyProject(rootDir, config);
    enrichGraphWithState(graph);
    graph.planDiff = parseAlchemyPlanOutput(stdinText, graph);
    const result = evaluateRules(graph, ALL_RULES, config, started);
    emitOutput(renderReport(result, opts), opts.outputFile);
    return result.shouldFail ? 1 : 0;
  }

  const { exitCode } = await runScan(opts);
  return exitCode;
}
