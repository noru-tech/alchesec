/**
 * Applies every autofix to real Alchemy code and type-checks the result, so that an Alchemy API
 * change (or a wrong prop name in a rule) is caught before `--fix` breaks someone's build.
 *
 *   bun scripts/verify-autofixes.ts            # the versions pinned below
 *   bun scripts/verify-autofixes.ts --latest   # whatever is on npm now
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { analyzeAlchemySnippet } from "@alchesec/analyzer-ast";
import { applyAutofixes, evaluateRules } from "@alchesec/core";
import { ALL_RULES } from "@alchesec/rules";
import ts from "typescript";

const PINNED = { v2: "2.0.0-beta.88", v1: "0.94.0" };
const V2_PACKAGES = ["alchemy", "@alchemy.run/aws", "@alchemy.run/cloudflare", "@alchemy.run/gcp"];

/** Fixes that edit .gitignore, not TypeScript. */
const NOT_TYPESCRIPT = new Set(["ALC-STATE-001", "ALC-STATE-005"]);

const useLatest = process.argv.includes("--latest");
const fixtures = resolve(import.meta.dir, "../fixtures/autofix");
const workDir = mkdtempSync(join(tmpdir(), "alchesec-autofix-"));
const problems: string[] = [];

function install(name: string, dependencies: Record<string, string>): string {
  const dir = join(workDir, name);
  mkdirSync(dir);
  writeFileSync(join(dir, "package.json"), JSON.stringify({ private: true, type: "module", dependencies: { ...dependencies, "@types/node": "^24" } }));
  const proc = spawnSync("bun", ["install", "--ignore-scripts"], { cwd: dir, encoding: "utf8" });
  if (proc.status !== 0) throw new Error(`Installing ${name} failed:\n${proc.stderr}`);
  const { version } = JSON.parse(readFileSync(join(dir, "node_modules/alchemy/package.json"), "utf8"));
  console.log(`${name}: alchemy@${version}`);
  return dir;
}

function typeErrors(dir: string, files: string[]): Map<string, string[]> {
  const program = ts.createProgram(files, {
    strict: true,
    noEmit: true,
    skipLibCheck: true,
    target: ts.ScriptTarget.ESNext,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    lib: ["lib.esnext.d.ts", "lib.dom.d.ts", "lib.dom.iterable.d.ts"],
    allowImportingTsExtensions: true,
    types: ["node"],
    typeRoots: [join(dir, "node_modules/@types")],
  });
  return new Map(
    files.map((file) => {
      const source = program.getSourceFile(file)!;
      const diagnostics = [
        ...program.getSyntacticDiagnostics(source),
        ...program.getSemanticDiagnostics(source),
      ];
      return [
        file,
        diagnostics.map((d) => {
          const { line } = source.getLineAndCharacterOfPosition(d.start ?? 0);
          const text = ts.flattenDiagnosticMessageText(d.messageText, " ").slice(0, 300);
          return `${text}\n      > ${source.text.split("\n")[line]?.trim()}`;
        }),
      ];
    }),
  );
}

const fixableFindings = (path: string, code: string) => {
  const graph = analyzeAlchemySnippet(code, path);
  return evaluateRules(graph, ALL_RULES, { stage: "prod" }).activeFindings.filter((f) => f.fix);
};

/** Type-checks a fixture as written, with each rule's fixes alone, and with all fixes together. */
function verify(name: "v1" | "v2", dir: string): Set<string> {
  const code = readFileSync(join(fixtures, `${name}.ts`), "utf8");
  const original = join(dir, "original.ts");
  const findings = fixableFindings(original, code);
  const ruleIds = [...new Set(findings.map((f) => f.ruleId))].sort();
  const cases = new Map<string, string[]>([
    ["original", []],
    ["all fixes", ruleIds],
    ...ruleIds.map((id): [string, string[]] => [id, [id]]),
  ]);

  const files = new Map<string, string>();
  for (const [label, ids] of cases) {
    const file = join(dir, `${label.replace(" ", "-")}.ts`);
    files.set(label, file);
    writeFileSync(file, code);
    const selected = fixableFindings(file, code).filter((f) => ids.some((id) => id === f.ruleId));
    applyAutofixes(selected, { [file]: code }, { includeUnsafe: true });
    const remaining = new Set(fixableFindings(file, readFileSync(file, "utf8")).map((f) => f.ruleId));
    for (const id of ids) {
      if (remaining.has(id)) problems.push(`${name} ${label}: ${id} is still reported after its fix`);
    }
  }

  const errors = typeErrors(dir, [...files.values()]);
  const preexisting = errors.get(original) ?? [];
  for (const [label, file] of files) {
    // An error in the fixture itself is reported once, not again for every fix.
    const messages = (errors.get(file) ?? []).filter((m) => file === original || !preexisting.includes(m));
    console.log(`  ${messages.length ? "✗" : "✓"} ${label}`);
    for (const message of messages) problems.push(`${name} ${label}: ${message}`);
  }
  return new Set(ruleIds);
}

try {
  const version = (pinned: string) => (useLatest ? "latest" : pinned);
  const v2Dir = install("v2", Object.fromEntries(V2_PACKAGES.map((p) => [p, version(PINNED.v2)])));
  const v2Rules = verify("v2", v2Dir);
  const v1Dir = install("v1", { alchemy: PINNED.v1 });
  verify("v1", v1Dir);

  for (const rule of ALL_RULES) {
    const hasFix = /\bfix\b/.test(rule.evaluate.toString());
    if (hasFix && !NOT_TYPESCRIPT.has(rule.id) && !v2Rules.has(rule.id)) {
      problems.push(`${rule.id} has an autofix, but nothing in fixtures/autofix/v2.ts triggers it`);
    }
  }
} finally {
  if (!process.env.KEEP_AUTOFIX_DIR) rmSync(workDir, { recursive: true, force: true });
}

if (problems.length > 0) {
  console.error(`\n${problems.length} problem(s):\n${problems.map((p) => `  - ${p}`).join("\n")}`);
  process.exit(1);
}
console.log("\n✓ Every autofix type-checks.");
