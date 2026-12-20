import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import type { AlchemyGraph } from "@alchesec/core";
import { parseSync } from "oxc-parser";
import { createEmptyGraphRaw, extractFileToGraphWithParser } from "./ast-core.ts";

export function extractFileToGraph(
  filePath: string,
  source: string,
  graph: AlchemyGraph,
): void {
  extractFileToGraphWithParser(filePath, source, graph, (fp, src) => parseSync(fp, src));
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

export function analyzeDirectoryFast(rootDir: string): AlchemyGraph {
  const graph = createEmptyGraph(rootDir);
  const files = discoverTypeScriptFiles(rootDir);

  for (const filePath of files) {
    const content = readFileSync(filePath, "utf8");
    const looksRelevant =
      /alchemy|@alchemy\.run|Cloudflare|AWS\.|GCP\.|R2Bucket|D1Database|KVNamespace|Worker\(/i.test(
        content,
      );
    if (!looksRelevant && files.length > 1) continue;

    graph.filesScanned.push(filePath);
    graph.fileContents[filePath] = content;
    extractFileToGraph(filePath, content, graph);
  }

  return graph;
}
