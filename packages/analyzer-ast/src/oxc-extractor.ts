import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import type { AlchemyGraph } from "@alchesec/core";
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
        const ext = extname(entry);
        if (
          (ext === ".ts" || ext === ".tsx" || ext === ".mts" || ext === ".mjs") &&
          !entry.endsWith(".d.ts") &&
          !entry.endsWith(".test.ts") &&
          !entry.endsWith(".spec.ts")
        ) {
          results.push(full);
        }
      }
    }
  }

  const resolved = resolve(rootDir);
  const st = statSync(resolved);
  if (st.isFile()) {
    return [resolved];
  }
  walk(resolved);

  results.sort((a, b) => {
    const aIsEntry = relative(resolved, a).includes("alchemy.run") ? 0 : 1;
    const bIsEntry = relative(resolved, b).includes("alchemy.run") ? 0 : 1;
    if (aIsEntry !== bIsEntry) return aIsEntry - bIsEntry;
    return a.localeCompare(b);
  });

  return results;
}

export function createEmptyGraph(rootDir: string): AlchemyGraph {
  return createEmptyGraphRaw(resolve(rootDir));
}

export function analyzeDirectoryFast(
  rootDir: string,
  options: { stage?: string } = {},
): AlchemyGraph {
  const graph = createEmptyGraph(rootDir);
  const files = discoverTypeScriptFiles(rootDir);
  const projectCtx = createProjectExtractionContext();
  const parseFn = (fp: string, src: string) => parseSync(fp, src);

  const relevantFiles: Array<{ filePath: string; content: string }> = [];

  // Pass 1: collect cross-file constants, stage configs & RemovalPolicy combinators across the project
  for (const filePath of files) {
    const content = readFileSync(filePath, "utf8");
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
