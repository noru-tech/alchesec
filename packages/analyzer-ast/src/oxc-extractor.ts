import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve, sep } from "node:path";
import { createPathFilter, InvalidInputError, type AlchemyGraph, type PathFilter } from "@alchesec/core";
import { parseSync } from "oxc-parser";
import {
  applyNamedAuthAnnotationsToGraph,
  collectProjectContextFromFile,
  createEmptyGraphRaw,
  createProjectExtractionContext,
  extractFileToGraphWithParser,
  postProcessAlchemyGraph,
  type ProjectExtractionContext,
} from "./ast-core.ts";

export function extractFileToGraph(
  filePath: string,
  source: string,
  graph: AlchemyGraph,
  projectCtx?: ProjectExtractionContext,
  stage?: string,
): void {
  extractFileToGraphWithParser(
    filePath,
    source,
    graph,
    (fp, src) => parseSync(fp, src),
    projectCtx,
    stage,
  );
}

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  ".turbo",
  ".alchemy",
  "coverage",
  "test",
  "tests",
  "__tests__",
  "fixtures",
  "__fixtures__",
]);

function isSourceFileName(name: string): boolean {
  return (
    [".ts", ".tsx", ".mts", ".mjs"].includes(extname(name)) &&
    !name.endsWith(".d.ts") &&
    !name.endsWith(".test.ts") &&
    !name.endsWith(".spec.ts")
  );
}

/** Whether a scan would discover this file, given its `/`-separated path relative to the scan root. */
export function isDiscoverableSourcePath(relativePath: string): boolean {
  const segments = relativePath.split("/");
  return isSourceFileName(segments.at(-1)!) && !segments.some((s) => SKIP_DIRS.has(s));
}

export function discoverTypeScriptFiles(rootDir: string): string[] {
  const results: string[] = [];

  function walk(dir: string): void {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }

    for (const entry of entries) {
      if (SKIP_DIRS.has(entry)) continue;
      const full = join(dir, entry);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        if (isSourceFileName(entry)) results.push(full);
      }
    }
  }

  const resolved = resolve(rootDir);
  const st = statSync(resolved);
  if (st.isFile()) {
    return [resolved];
  }
  walk(resolved);
  return results;
}

export function createEmptyGraph(rootDir: string): AlchemyGraph {
  return createEmptyGraphRaw(resolve(rootDir));
}

export function analyzeDirectoryFast(
  rootDir: string,
  options: AnalyzeSourcesOptions = {},
): AlchemyGraph {
  return analyzeSources(
    rootDir,
    discoverTypeScriptFiles(rootDir).map((filePath) => ({
      filePath,
      read: () => readFileSync(filePath, "utf8"),
    })),
    options,
  );
}

export interface AnalyzeSourcesOptions extends PathFilter {
  stage?: string;
}

export interface SourceFileInput {
  /** Absolute path. The file does not have to exist on disk. */
  filePath: string;
  read: () => string;
}

/** Analyzes a set of source files as one project rooted at `rootDir`. */
export function analyzeSources(
  rootDir: string,
  sources: SourceFileInput[],
  options: AnalyzeSourcesOptions = {},
): AlchemyGraph {
  const graph = createEmptyGraph(rootDir);
  const pathOf = (filePath: string) => relative(graph.rootDir, filePath).split(sep).join("/");
  const isIncluded = createPathFilter(options);
  // An empty relative path means the scan target is the file itself.
  const files = sources.filter((s) => pathOf(s.filePath) === "" || isIncluded(pathOf(s.filePath)));
  if (files.length < sources.length) {
    if (files.length === 0) {
      throw new InvalidInputError(
        `The include/exclude config leaves none of the ${sources.length} source file(s) in ${graph.rootDir} to scan.`,
      );
    }
    const kept = new Set(files);
    graph.filesExcluded = sources.filter((s) => !kept.has(s)).map((s) => s.filePath);
  }
  const entryRank = (s: SourceFileInput) => (pathOf(s.filePath).includes("alchemy.run") ? 0 : 1);
  files.sort((a, b) => entryRank(a) - entryRank(b) || a.filePath.localeCompare(b.filePath));

  const projectCtx = createProjectExtractionContext();
  const parseFn = (fp: string, src: string) => parseSync(fp, src);

  const relevantFiles: Array<{ filePath: string; content: string }> = [];

  // Pass 1: collect cross-file constants, stage configs & RemovalPolicy combinators across the project
  for (const { filePath, read } of files) {
    const content = read();
    const looksRelevant =
      /alchemy|@alchemy\.run|Cloudflare|AWS\.|GCP\.|R2Bucket|D1Database|KVNamespace|Worker\(|RemovalPolicy|BucketSettings|SqlInstanceSettings|ServerlessBackendService|ProjectAuditConfigs|CustomRole|SqlJob/i.test(
        content,
      );
    if (looksRelevant || files.length <= 80) {
      collectProjectContextFromFile(filePath, content, projectCtx, parseFn);
    }
    if (!looksRelevant && files.length > 1) continue;
    relevantFiles.push({ filePath, content });
  }

  // Pass 2: extract resources, spreads, data-driven loops, and stacks with shared context
  for (const { filePath, content } of relevantFiles) {
    graph.filesScanned.push(filePath);
    graph.fileContents[filePath] = content;
    extractFileToGraph(filePath, content, graph, projectCtx, options.stage);
  }

  // Pass 3: apply cross-file named `// alchesec-auth <id>: <reason>` annotations, merge companion settings, and build GCP resource/SA graph
  applyNamedAuthAnnotationsToGraph(graph, projectCtx.namedAuthAnnotations);
  postProcessAlchemyGraph(graph);

  return graph;
}
