import type { AlchemyGraph, PathFilter } from "@alchesec/core";
import { parseSync } from "oxc-parser";
import { analyzeSnippetWithParser } from "./ast-core.ts";
import { enrichGraphDeep } from "./deep-analyzer.ts";
import {
  analyzeDirectoryFast,
  createEmptyGraph,
  extractFileToGraph,
} from "./oxc-extractor.ts";

export interface AstAnalyzeOptions extends PathFilter {
  deep?: boolean;
  stage?: string;
}

export function analyzeAlchemyProject(
  rootDir: string,
  options: AstAnalyzeOptions = {},
): AlchemyGraph {
  const graph = analyzeDirectoryFast(rootDir, options);
  if (options.deep) {
    enrichGraphDeep(graph);
  }
  return graph;
}

export function analyzeAlchemySnippet(
  code: string,
  filePath = "alchemy.run.ts",
): AlchemyGraph {
  return analyzeSnippetWithParser(code, (fp, src) => parseSync(fp, src), filePath);
}

export { lookupResourceCatalog, RESOURCE_CATALOG } from "./catalog.ts";
export { enrichGraphDeep } from "./deep-analyzer.ts";
export {
  analyzeDirectoryFast,
  analyzeSources,
  createEmptyGraph,
  extractFileToGraph,
  isDiscoverableSourcePath,
  type SourceFileInput,
} from "./oxc-extractor.ts";
