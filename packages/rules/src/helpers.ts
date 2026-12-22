import type {
  AlchemyGraph,
  FindingFix,
  PropertyValue,
  ResourceNode,
  RuleRuntimeConfig,
  SourceSpan,
  TextEdit,
} from "@alchesec/core";

export function isProdContext(
  resource: ResourceNode,
  graph: AlchemyGraph,
  config: RuleRuntimeConfig,
): boolean {
  const stage = (config.stage ?? resource.stage ?? graph.stacks[0]?.stage ?? "prod").toLowerCase();
  return stage === "prod" || stage === "production" || stage === "live";
}

export function getBoolProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): boolean | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "boolean") {
      return p.value;
    }
  }
  return undefined;
}

export function getStringProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): string | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "string") {
      return p.value;
    }
  }
  return undefined;
}

export function getNumberProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): number | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "number") {
      return p.value;
    }
  }
  return undefined;
}

export function getObjectProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): Record<string, PropertyValue> | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "object" && p.properties) {
      return p.properties;
    }
  }
  return undefined;
}

export function walkProperties(
  props: Record<string, PropertyValue>,
  visitor: (key: string, val: PropertyValue, path: string[]) => void,
  prefix: string[] = [],
): void {
  for (const [k, v] of Object.entries(props)) {
    const path = [...prefix, k];
    visitor(k, v, path);
    if (v.kind === "object" && v.properties) {
      walkProperties(v.properties, visitor, path);
    } else if (v.kind === "array" && v.items) {
      v.items.forEach((item, idx) => {
        if (item.kind === "object" && item.properties) {
          walkProperties(item.properties, visitor, [...path, `[${idx}]`]);
        }
      });
    }
  }
}

export function hasDeletionOrRetentionProtection(resource: ResourceNode): boolean {
  if (getBoolProp(resource.properties, "forceDestroy") === true) {
    return false;
  }
  const removalPolicy = getStringProp(resource.properties, "removalPolicy")?.toLowerCase();
  if (removalPolicy === "retain" || removalPolicy === "protect") {
    return true;
  }
  // Alchemy v1: `delete: false` keeps the cloud resource when it leaves the stack.
  if (resource.alchemyVersion !== "v2" && getBoolProp(resource.properties, "delete") === false) {
    return true;
  }
  return (
    getBoolProp(
      resource.properties,
      "deletionProtection",
      "deletionProtectionEnabled",
      "deleteProtection",
      "retain",
      "protect",
    ) === true
  );
}

/**
 * Builds an Alchemy version-aware deletion/retention protection autofix:
 * - Alchemy v2: appends `.pipe(protect())` (reusing existing `alchemy/RemovalPolicy` import or adding one)
 * - Alchemy v1/unknown: sets `delete: false`, which only Cloudflare resources support
 */
export function buildRemovalPolicyFix(
  resource: ResourceNode,
  graph: AlchemyGraph,
): FindingFix | undefined {
  if (getBoolProp(resource.properties, "forceDestroy") === true) {
    return undefined;
  }

  if (resource.alchemyVersion !== "v2") {
    return resource.provider === "cloudflare"
      ? buildSetPropertiesFix(resource, graph, "Set delete: false", { delete: "false" })
      : undefined;
  }

  const callSpan = resource.callSpan;
  if (!callSpan) return undefined;
  const src = graph.fileContents[callSpan.filePath];
  if (!src) return undefined;
  const rawCall = src.slice(callSpan.startOffset, callSpan.endOffset);
  if (!rawCall.endsWith(")")) return undefined;

  let pipeCall = "protect()";
  let needsImport = false;

  if (/import\s*\{[^}]*\bprotect\b(?!\s+as\b)[^}]*\}\s*from\s*["']alchemy\/RemovalPolicy["']/.test(src)) {
    pipeCall = "protect()";
  } else {
    const nsMatch =
      /import\s*\*\s*as\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s*["']alchemy\/RemovalPolicy["']/.exec(src);
    if (nsMatch?.[1]) {
      pipeCall = `${nsMatch[1]}.protect()`;
    } else if (/import\s*\{[^}]*\bretain\b(?!\s+as\b)[^}]*\}\s*from\s*["']alchemy\/RemovalPolicy["']/.test(src)) {
      pipeCall = "retain()";
    } else {
      pipeCall = "protect()";
      needsImport = true;
    }
  }

  const edits = [
    {
      filePath: callSpan.filePath,
      startOffset: callSpan.endOffset,
      endOffset: callSpan.endOffset,
      replacement: `.pipe(${pipeCall})`,
    },
  ];

  if (needsImport) {
    edits.unshift(
      insertImport(callSpan.filePath, src, 'import { protect } from "alchemy/RemovalPolicy";'),
    );
  }

  return {
    description: `Protect resource with .pipe(${pipeCall})`,
    safe: true,
    edits,
  };
}

function insertImport(filePath: string, src: string, statement: string): TextEdit {
  let offset = 0;
  if (src.startsWith("#!")) {
    const nl = src.indexOf("\n");
    offset = nl === -1 ? src.length : nl + 1;
  }
  return { filePath, startOffset: offset, endOffset: offset, replacement: `${statement}\n` };
}

/**
 * Replaces a `process.env.X` prop with a redacted value. Only where the replacement is known to
 * type-check: `env` on Alchemy v2, and `bindings` on v1, whose `env` accepts plain strings only.
 */
export function buildRedactEnvFix(
  resource: ResourceNode,
  graph: AlchemyGraph,
  envName: string,
  path: string[],
  value: PropertyValue,
): FindingFix | undefined {
  const { span, raw } = value;
  const src = span && graph.fileContents[span.filePath];
  if (!src || !raw) return undefined;
  const edit = {
    filePath: span.filePath,
    startOffset: span.startOffset,
    endOffset: span.endOffset,
  };

  if (resource.alchemyVersion !== "v2") {
    if (path[0] !== "bindings" || !/^import\s+alchemy\b/m.test(src)) return undefined;
    return {
      description: `Wrap ${raw} with alchemy.secret(...)`,
      safe: false,
      edits: [{ ...edit, replacement: `alchemy.secret(${raw})` }],
    };
  }

  if (path[0] !== "env") return undefined;
  const hasConfig =
    /^import\s+(?:\*\s*as\s+Config\s+from\s*["']effect\/Config["']|\{[^}]*\bConfig\b(?!\s+as\b)[^}]*\}\s*from\s*["']effect["'])/m.test(src);
  // Some other `Config` is in scope, so importing Effect's could conflict.
  if (!hasConfig && /\bConfig\b/.test(src)) return undefined;
  const edits = [{ ...edit, replacement: `Config.Redacted("${envName}")` }];
  if (!hasConfig) {
    edits.unshift(insertImport(span.filePath, src, 'import * as Config from "effect/Config";'));
  }
  return { description: `Replace ${raw} with Config.Redacted("${envName}")`, safe: false, edits };
}

/**
 * Narrows `Provider.ReadWriteX(resource)` and its layer (`ReadWriteXBinding`, `...Http`, or
 * `...Local`) to their `ReadX` counterparts. Both must change together, so there is no fix
 * unless the file has exactly one of each.
 */
export function buildReadOnlyBindingFix(
  graph: AlchemyGraph,
  filePath: string,
  bindingSymbol: string,
): FindingFix | undefined {
  const target = /\bReadWrite([A-Z]\w*?)(?:Binding|Http|Local)?$/.exec(bindingSymbol)?.[1];
  const src = graph.fileContents[filePath];
  if (!target || !src) return undefined;
  const uses = [...src.matchAll(/(?<=\.)ReadWrite([A-Z]\w*?)(Binding|Http|Local)?\b/g)].filter(
    (m) => m[1] === target,
  );
  const layers = uses.filter((m) => m[2]);
  if (uses.length !== 2 || layers.length !== 1) return undefined;
  return {
    description: `Narrow ReadWrite${target} to Read${target}`,
    safe: true,
    edits: uses.map((m) => ({
      filePath,
      startOffset: m.index,
      endOffset: m.index + "ReadWrite".length,
      replacement: "Read",
    })),
  };
}

function insertIntoObject(src: string, span: SourceSpan, snippet: string): TextEdit | undefined {
  const rawObj = src.slice(span.startOffset, span.endOffset);
  if (!rawObj.startsWith("{") || !rawObj.endsWith("}")) return undefined;
  const inner = rawObj.slice(1, -1).trim();
  const insertPos = span.endOffset - 1;
  return {
    filePath: span.filePath,
    startOffset: insertPos,
    endOffset: insertPos,
    replacement: inner.length === 0 || inner.endsWith(",") ? ` ${snippet} ` : `, ${snippet} `,
  };
}

/** The call's only argument is its ID, so a config object can be appended after it. */
const ID_ONLY_CALL = /\(\s*(?:"[^"\n]*"|'[^'\n]*'|`[^`]*`|[\w$.]+)\s*\)$/;

function appendConfigArgument(
  resource: ResourceNode,
  graph: AlchemyGraph,
  snippet: string,
): TextEdit | undefined {
  const callSpan = resource.callSpan;
  if (!callSpan) return undefined;
  const src = graph.fileContents[callSpan.filePath];
  if (!src) return undefined;
  // `Bucket("A", props)` already has a config argument we cannot edit; adding another breaks the call.
  if (!ID_ONLY_CALL.test(src.slice(callSpan.startOffset, callSpan.endOffset))) return undefined;
  const insertPos = callSpan.endOffset - 1;
  return {
    filePath: callSpan.filePath,
    startOffset: insertPos,
    endOffset: insertPos,
    replacement: `, { ${snippet} }`,
  };
}

/**
 * Builds a syntax-safe byte-span edit that injects a property into a resource's
 * config object (or adds a config object if the constructor only has an ID argument).
 * Use `buildSetPropertiesFix` when the property may already be present.
 */
export function buildInsertPropertyFix(
  resource: ResourceNode,
  graph: AlchemyGraph,
  description: string,
  propertySnippet: string,
  safe = true,
): FindingFix | undefined {
  const cfgSpan = resource.configObjectSpan;
  const src = cfgSpan ? graph.fileContents[cfgSpan.filePath] : undefined;
  const edit = cfgSpan
    ? src && insertIntoObject(src, cfgSpan, propertySnippet)
    : appendConfigArgument(resource, graph, propertySnippet);
  return edit ? { description, safe, edits: [edit] } : undefined;
}

/** Property names mapped to source text, or to a nested patch merged into an existing object. */
export interface PropertyPatch {
  [key: string]: string | PropertyPatch;
}

function renderPatch(patch: PropertyPatch): string {
  return Object.entries(patch)
    .map(([k, v]) => `${k}: ${typeof v === "string" ? v : `{ ${renderPatch(v)} }`}`)
    .join(", ");
}

const PLAIN_LITERAL = /^(?:true|false|null|undefined|-?[\d_.]+|"[^"\n]*"|'[^'\n]*')$/;

/** Returns undefined when an existing value is an expression we must not overwrite. */
function patchObject(
  src: string,
  objSpan: SourceSpan,
  props: Record<string, PropertyValue>,
  patch: PropertyPatch,
): TextEdit[] | undefined {
  const edits: TextEdit[] = [];
  const missing: PropertyPatch = {};
  for (const [key, value] of Object.entries(patch)) {
    const existing = props[key];
    const span = existing?.span;
    const writtenHere =
      span !== undefined &&
      span.filePath === objSpan.filePath &&
      span.startOffset > objSpan.startOffset &&
      span.endOffset < objSpan.endOffset;
    if (existing && !span) return undefined;
    if (!existing || !span || !writtenHere) {
      // Absent, or inherited from a spread that a trailing property overrides.
      missing[key] = value;
      continue;
    }

    const current = src.slice(span.startOffset, span.endOffset);
    // Shorthand (`{ versioning }`) has no separate value to replace.
    if (!src.slice(objSpan.startOffset, span.startOffset).trimEnd().endsWith(":")) return undefined;
    if (typeof value !== "string" && existing.kind === "object" && current.startsWith("{")) {
      const nested = patchObject(src, span, existing.properties ?? {}, value);
      if (!nested) return undefined;
      edits.push(...nested);
      continue;
    }
    if (!PLAIN_LITERAL.test(current)) return undefined;
    const replacement = typeof value === "string" ? value : `{ ${renderPatch(value)} }`;
    if (current === replacement) continue;
    edits.push({
      filePath: span.filePath,
      startOffset: span.startOffset,
      endOffset: span.endOffset,
      replacement,
    });
  }
  if (Object.keys(missing).length > 0) {
    const insert = insertIntoObject(src, objSpan, renderPatch(missing));
    if (!insert) return undefined;
    edits.push(insert);
  }
  return edits;
}

/**
 * Builds an edit that sets properties on a resource's config object: absent keys are
 * inserted, plain literals replaced, and nested objects merged, so the result never has
 * duplicate keys. Offers no fix when the current value is an expression.
 */
export function buildSetPropertiesFix(
  resource: ResourceNode,
  graph: AlchemyGraph,
  description: string,
  patch: PropertyPatch,
  safe = true,
): FindingFix | undefined {
  const cfgSpan = resource.configObjectSpan;
  if (!cfgSpan) {
    return buildInsertPropertyFix(resource, graph, description, renderPatch(patch), safe);
  }
  const src = graph.fileContents[cfgSpan.filePath];
  if (!src) return undefined;
  const edits = patchObject(src, cfgSpan, resource.properties, patch);
  return edits && edits.length > 0 ? { description, safe, edits } : undefined;
}
