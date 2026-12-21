import type {
  AlchemyGraph,
  FindingFix,
  PropertyValue,
  ResourceNode,
  RuleRuntimeConfig,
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
 * - Alchemy v1/unknown: inserts the provided config property snippet
 */
export function buildRemovalPolicyFix(
  resource: ResourceNode,
  graph: AlchemyGraph,
  v1Description: string,
  v1PropertySnippet: string,
): FindingFix | undefined {
  if (getBoolProp(resource.properties, "forceDestroy") === true) {
    return undefined;
  }

  if (resource.alchemyVersion !== "v2") {
    return buildInsertPropertyFix(resource, graph, v1Description, v1PropertySnippet, true);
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
    let importOffset = 0;
    if (src.startsWith("#!")) {
      const nl = src.indexOf("\n");
      importOffset = nl === -1 ? src.length : nl + 1;
    }
    edits.unshift({
      filePath: callSpan.filePath,
      startOffset: importOffset,
      endOffset: importOffset,
      replacement: 'import { protect } from "alchemy/RemovalPolicy";\n',
    });
  }

  return {
    description: `Protect resource with .pipe(${pipeCall})`,
    safe: true,
    edits,
  };
}

/**
 * Builds a syntax-safe byte-span edit that injects a property into a resource's
 * config object (or adds a config object if the constructor only has an ID argument).
 */
export function buildInsertPropertyFix(
  resource: ResourceNode,
  graph: AlchemyGraph,
  description: string,
  propertySnippet: string,
  safe = true,
): FindingFix | undefined {
  const cfgSpan = resource.configObjectSpan;
  if (cfgSpan) {
    const src = graph.fileContents[cfgSpan.filePath];
    if (!src) return undefined;
    const rawObj = src.slice(cfgSpan.startOffset, cfgSpan.endOffset);
    if (!rawObj.startsWith("{") || !rawObj.endsWith("}")) return undefined;

    const inner = rawObj.slice(1, -1).trim();
    const insertPos = cfgSpan.endOffset - 1;
    const prefix =
      inner.length === 0
        ? ` ${propertySnippet} `
        : inner.endsWith(",")
          ? ` ${propertySnippet} `
          : `, ${propertySnippet} `;

    return {
      description,
      safe,
      edits: [
        {
          filePath: cfgSpan.filePath,
          startOffset: insertPos,
          endOffset: insertPos,
          replacement: prefix,
        },
      ],
    };
  }

  const callSpan = resource.callSpan;
  if (callSpan) {
    const src = graph.fileContents[callSpan.filePath];
    if (!src) return undefined;
    const rawCall = src.slice(callSpan.startOffset, callSpan.endOffset);
    if (!rawCall.endsWith(")")) return undefined;
    const insertPos = callSpan.endOffset - 1;
    return {
      description,
      safe,
      edits: [
        {
          filePath: callSpan.filePath,
          startOffset: insertPos,
          endOffset: insertPos,
          replacement: `, { ${propertySnippet} }`,
        },
      ],
    };
  }

  return undefined;
}
