import type {
  AuthenticatedEntrypointConfig,
  AuthenticatedEntrypointEntry,
} from "./config-types.ts";
import { offsetToLineColumn, type AlchemyGraph } from "./ir.ts";
import type { Finding, SuppressionRecord, TextEdit } from "./rule.ts";

export interface ParsedComment {
  value: string;
  start: number;
  end: number;
}

export interface ParsedProgramResult {
  program: unknown;
  comments: ParsedComment[];
  errors: unknown[];
}

export type SourceParserFn = (
  filePath: string,
  source: string,
) => ParsedProgramResult;

const IGNORE_PATTERN =
  /alchesec-ignore(?:-next-line)?\s+([A-Z]{2,6}-[A-Z0-9]{2,8}-\d{3}|\*)(?:\s*:\s*(.*))?$/i;

const TARGET_TOKEN_RE = /^[A-Za-z0-9_.*-]+$/;

export interface AuthAnnotationRecord {
  /** Target resource IDs or wildcard patterns; empty means line-adjacent resource */
  resourceIds: string[];
  reason: string;
  line: number;
  filePath: string;
  missingReason?: boolean;
}

function parseAuthAnnotationDirective(
  text: string,
): { resourceIds: string[]; rawReason: string } | undefined {
  const lower = text.toLowerCase();
  const idx = lower.indexOf("alchesec-auth");
  if (idx === -1) return undefined;

  let rest = text.slice(idx + "alchesec-auth".length);
  if (rest.toLowerCase().startsWith("-next-line")) {
    rest = rest.slice("-next-line".length);
  }
  // Ensure directive boundary (must be end, whitespace, or ':')
  if (rest.length > 0 && !/^[\s:]/.test(rest)) {
    return undefined;
  }

  const colonIdx = rest.indexOf(":");
  const rawTargets = (colonIdx === -1 ? rest : rest.slice(0, colonIdx)).trim();
  const rawReason = colonIdx === -1 ? "" : rest.slice(colonIdx + 1).trim();

  if (!rawTargets) {
    return { resourceIds: [], rawReason };
  }

  const parts = rawTargets
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0 || !parts.every((p) => TARGET_TOKEN_RE.test(p))) {
    return undefined;
  }

  return { resourceIds: parts, rawReason };
}

export function extractAuthAnnotationsFromComments(
  filePath: string,
  source: string,
  comments: ParsedComment[],
): AuthAnnotationRecord[] {
  const records: AuthAnnotationRecord[] = [];
  for (const comment of comments) {
    const parsed = parseAuthAnnotationDirective(comment.value.trim());
    if (!parsed) continue;

    const { line } = offsetToLineColumn(source, comment.start);
    records.push({
      resourceIds: parsed.resourceIds,
      reason: parsed.rawReason || "(no audit reason provided)",
      line,
      filePath,
      missingReason: parsed.rawReason.length === 0,
    });
  }
  return records;
}

export function extractAuthAnnotationsWithParser(
  filePath: string,
  source: string,
  parseFn: SourceParserFn,
): AuthAnnotationRecord[] {
  const parsed = parseFn(filePath, source);
  return extractAuthAnnotationsFromComments(filePath, source, parsed.comments);
}

export function matchesResourcePattern(resourceId: string, pattern: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed) return false;
  const target = resourceId.toLowerCase();
  const pat = trimmed.toLowerCase();
  if (pat === "*" || pat === target) {
    return true;
  }
  if (!pat.includes("*")) {
    return false;
  }
  // Linear-time wildcard matching (`*` matches any sequence) without dynamic RegExp
  const segments = pat.split("*");
  let pos = 0;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    if (i === 0) {
      if (!target.startsWith(seg)) return false;
      pos = seg.length;
    } else if (i === segments.length - 1) {
      if (!target.endsWith(seg) || target.length - seg.length < pos) return false;
      pos = target.length;
    } else if (seg.length > 0) {
      const found = target.indexOf(seg, pos);
      if (found === -1) return false;
      pos = found + seg.length;
    }
  }
  return true;
}

export function normalizeAuthenticatedEntrypoints(
  entries: AuthenticatedEntrypointConfig[] | undefined,
  stage?: string,
): AuthenticatedEntrypointEntry[] {
  if (!entries || entries.length === 0) return [];
  const stageLower = stage?.toLowerCase();
  const normalized: AuthenticatedEntrypointEntry[] = [];
  for (const entry of entries) {
    if (typeof entry === "string") {
      for (const part of entry.split(",")) {
        const id = part.trim();
        if (!id) continue;
        normalized.push({
          resourceId: id,
          reason: "Declared in authenticatedEntrypoints",
        });
      }
    } else if (entry && typeof entry.resourceId === "string" && entry.resourceId.trim()) {
      if (
        stageLower &&
        Array.isArray(entry.stages) &&
        entry.stages.length > 0 &&
        !entry.stages.some((s) => s.toLowerCase() === stageLower)
      ) {
        continue;
      }
      normalized.push({
        resourceId: entry.resourceId.trim(),
        reason: entry.reason?.trim() || "(no audit reason provided)",
        stages: entry.stages,
      });
    }
  }
  return normalized;
}

export function applyAuthenticatedEntrypointsToGraph(
  graph: AlchemyGraph,
  entries: AuthenticatedEntrypointConfig[] | undefined,
  stage?: string,
): { graph: AlchemyGraph; matched: Array<{ resourceId: string; reason: string; source: "config" | "annotation" }> } {
  const normalized = normalizeAuthenticatedEntrypoints(entries, stage);
  const matched: Array<{ resourceId: string; reason: string; source: "config" | "annotation" }> = [];
  const matchedIds = new Set<string>();

  for (const res of graph.resources) {
    if (res.handlerSignals?.hasAuthGuard && res.handlerSignals.authSource === "annotation") {
      matched.push({
        resourceId: res.id,
        reason: res.handlerSignals.authReason ?? "(no audit reason provided)",
        source: "annotation",
      });
      matchedIds.add(res.id);
    }
  }

  if (normalized.length === 0) {
    return { graph, matched };
  }

  let changed = false;
  const nextResources = graph.resources.map((res) => {
    const entry = normalized.find((e) => matchesResourcePattern(res.id, e.resourceId));
    if (!entry) return res;
    if (!matchedIds.has(res.id)) {
      matched.push({
        resourceId: res.id,
        reason: entry.reason,
        source: "config",
      });
      matchedIds.add(res.id);
    }
    changed = true;
    return {
      ...res,
      handlerSignals: {
        ...res.handlerSignals,
        hasAuthGuard: true,
        authReason: entry.reason,
        authSource: "config" as const,
      },
    };
  });

  return {
    graph: changed ? { ...graph, resources: nextResources } : graph,
    matched,
  };
}

export function extractFileSuppressionsWithParser(
  filePath: string,
  source: string,
  parseFn: SourceParserFn,
): SuppressionRecord[] {
  const parsed = parseFn(filePath, source);
  const records: SuppressionRecord[] = [];

  for (const comment of parsed.comments) {
    const text = comment.value.trim();
    const match = IGNORE_PATTERN.exec(text);
    if (!match) continue;

    const ruleId = (match[1] ?? "*").toUpperCase();
    const rawReason = (match[2] ?? "").trim();
    const { line } = offsetToLineColumn(source, comment.start);

    records.push({
      ruleId,
      reason: rawReason || "(no audit reason provided)",
      line,
      filePath,
      missingReason: rawReason.length === 0,
    });
  }

  return records;
}

export function findMatchingSuppression(
  suppressions: SuppressionRecord[],
  filePath: string,
  ruleId: string,
  targetLine: number,
): SuppressionRecord | undefined {
  return suppressions.find(
    (s) =>
      s.filePath === filePath &&
      (s.ruleId === "*" || s.ruleId === ruleId.toUpperCase()) &&
      (s.line === targetLine || s.line === targetLine - 1),
  );
}

export interface AppliedFileFix {
  filePath: string;
  appliedCount: number;
  before: string;
  after: string;
}

export interface AutofixResult {
  appliedFiles: AppliedFileFix[];
  totalFixesApplied: number;
  skippedUnsafe: number;
  skippedOverlapOrInvalid: number;
}

export function computeAutofixesInMemory(
  findings: Finding[],
  fileContents: Record<string, string>,
  parseFn: SourceParserFn,
  options: { includeUnsafe?: boolean } = {},
): AutofixResult {
  const editsByFile = new Map<string, TextEdit[]>();
  let skippedUnsafe = 0;
  let skippedOverlapOrInvalid = 0;

  for (const finding of findings) {
    if (finding.suppressed || !finding.fix) continue;
    if (!finding.fix.safe && !options.includeUnsafe) {
      skippedUnsafe++;
      continue;
    }

    for (const edit of finding.fix.edits) {
      const list = editsByFile.get(edit.filePath) ?? [];
      list.push(edit);
      editsByFile.set(edit.filePath, list);
    }
  }

  const appliedFiles: AppliedFileFix[] = [];
  let totalFixesApplied = 0;

  for (const [filePath, edits] of editsByFile.entries()) {
    const before = fileContents[filePath];
    if (before === undefined) continue;

    // Deduplicate identical edits (e.g., when multiple rules emit the same import or .pipe(protect()) fix)
    const seenEdits = new Set<string>();
    const uniqueEdits: TextEdit[] = [];
    for (const edit of edits) {
      const key = `${edit.startOffset}:${edit.endOffset}:${edit.replacement}`;
      if (seenEdits.has(key)) continue;
      seenEdits.add(key);
      uniqueEdits.push(edit);
    }

    const sorted = [...uniqueEdits].sort((a, b) => b.startOffset - a.startOffset);
    let current = before;
    let lastStart = Number.POSITIVE_INFINITY;
    let appliedInFile = 0;

    for (const edit of sorted) {
      if (
        edit.startOffset < 0 ||
        edit.endOffset > before.length ||
        edit.endOffset > lastStart
      ) {
        skippedOverlapOrInvalid++;
        continue;
      }

      // Coalesce multiple zero-width property insertions at the same offset (e.g. two rules adding props to the same `{ ... }` object)
      let replacement = edit.replacement;
      if (
        edit.startOffset === edit.endOffset &&
        edit.startOffset === lastStart
      ) {
        // Two rules adding a config object to the same ID-only call: `, { a }` + `, { b }` => `, { a, b }`
        const appended = /^, \{ ([\s\S]*) \}$/.exec(replacement);
        if (appended && current.startsWith(", { ", edit.startOffset)) {
          current =
            current.slice(0, edit.startOffset) +
            `, { ${appended[1]}, ` +
            current.slice(edit.startOffset + ", { ".length);
          appliedInFile++;
          continue;
        }
        const nextSlice = current.slice(edit.startOffset).trimStart();
        const currTrimmed = replacement.trimEnd();
        if (
          currTrimmed.length > 0 &&
          // Whole lines, such as added imports, are not list items.
          !replacement.endsWith("\n") &&
          !currTrimmed.endsWith(",") &&
          nextSlice.length > 0 &&
          !nextSlice.startsWith(",") &&
          !nextSlice.startsWith("}")
        ) {
          replacement = `${currTrimmed}, `;
        }
      }

      current =
        current.slice(0, edit.startOffset) +
        replacement +
        current.slice(edit.endOffset);
      lastStart = edit.startOffset;
      appliedInFile++;
    }

    if (appliedInFile === 0) continue;

    if (/\.(ts|tsx|mts|js|mjs)$/.test(filePath)) {
      const check = parseFn(filePath, current);
      if (check.errors.length > 0) {
        skippedOverlapOrInvalid += appliedInFile;
        continue;
      }
    }

    appliedFiles.push({
      filePath,
      appliedCount: appliedInFile,
      before,
      after: current,
    });
    totalFixesApplied += appliedInFile;
  }

  return {
    appliedFiles,
    totalFixesApplied,
    skippedUnsafe,
    skippedOverlapOrInvalid,
  };
}
