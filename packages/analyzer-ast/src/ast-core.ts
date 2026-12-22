import {
  createSpan,
  extractAuthAnnotationsFromComments,
  matchesResourcePattern,
  type AlchemyGraph,
  type AlchemyVersion,
  type AuthAnnotationRecord,
  type PrivilegeLevel,
  type PropertyValue,
  type ResourceNode,
  type SourceParserFn,
  type StackNode,
} from "@alchesec/core/browser";
import { lookupResourceCatalog } from "./catalog.ts";
import { postProcessAlchemyGraph } from "./gcp-graph.ts";

// Minimal structural AST helper type so we stay resilient across oxc-parser node variants without `any`
interface AstNode {
  type: string;
  start?: number;
  end?: number;
  [key: string]: unknown;
}

export interface ProjectExtractionContext {
  constValues: Map<string, PropertyValue>;
  removalPolicyHelpers: Map<string, "retain" | "protect">;
  stageConfigs: Map<string, PropertyValue>;
  namedAuthAnnotations: AuthAnnotationRecord[];
}

export function createProjectExtractionContext(): ProjectExtractionContext {
  return {
    constValues: new Map(),
    removalPolicyHelpers: new Map(),
    stageConfigs: new Map(),
    namedAuthAnnotations: [],
  };
}

export function applyNamedAuthAnnotationsToGraph(
  graph: AlchemyGraph,
  annotations: AuthAnnotationRecord[],
): void {
  if (annotations.length === 0) return;
  for (const ann of annotations) {
    if (ann.resourceIds.length === 0) continue;
    for (const res of graph.resources) {
      if (ann.resourceIds.some((pat) => matchesResourcePattern(res.id, pat))) {
        res.handlerSignals = {
          ...res.handlerSignals,
          hasAuthGuard: true,
          authReason: ann.reason,
          authSource: "annotation",
        };
      }
    }
  }
}

interface LocalHelperDef {
  params: string[];
  returnExpr: AstNode;
}

interface ArrayHelperMeta {
  backingConst: string;
  shape: "entries" | "keys" | "values" | "array";
}

function isAstNode(value: unknown): value is AstNode {
  return (
    typeof value === "object" &&
    value !== null &&
    "type" in value &&
    typeof (value as { type: unknown }).type === "string"
  );
}

function unwrapExpr(node: AstNode | undefined): AstNode | undefined {
  let curr = node;
  while (curr) {
    if (
      (curr.type === "TSAsExpression" ||
        curr.type === "TSSatisfiesExpression" ||
        curr.type === "TSNonNullExpression" ||
        curr.type === "ParenthesizedExpression" ||
        curr.type === "TSTypeAssertion") &&
      isAstNode(curr.expression)
    ) {
      curr = curr.expression;
      continue;
    }
    break;
  }
  return curr;
}

function walkAst(node: unknown, visitor: (n: AstNode) => void): void {
  if (!isAstNode(node)) return;
  visitor(node);
  for (const [key, val] of Object.entries(node)) {
    if (key === "type" || key === "start" || key === "end") continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        walkAst(item, visitor);
      }
    } else if (isAstNode(val)) {
      walkAst(val, visitor);
    }
  }
}

function getMemberChain(node: AstNode): string | undefined {
  const unwrapped = unwrapExpr(node);
  if (!unwrapped) return undefined;
  if (unwrapped.type === "Identifier" && typeof unwrapped.name === "string") {
    return unwrapped.name;
  }
  // Unwrap TS instantiation expressions like `Cloudflare.Worker<Api>`
  if (unwrapped.type === "TSInstantiationExpression" && isAstNode(unwrapped.expression)) {
    return getMemberChain(unwrapped.expression);
  }
  // Unwrap curried zero-arg Alchemy v2 class factory calls like `Cloudflare.Worker<Api>()(...)`
  if (
    unwrapped.type === "CallExpression" &&
    isAstNode(unwrapped.callee) &&
    (!Array.isArray(unwrapped.arguments) || unwrapped.arguments.length === 0)
  ) {
    return getMemberChain(unwrapped.callee);
  }
  if (unwrapped.type === "MemberExpression") {
    const obj = isAstNode(unwrapped.object) ? getMemberChain(unwrapped.object) : undefined;
    const prop =
      !unwrapped.computed && isAstNode(unwrapped.property) && unwrapped.property.type === "Identifier"
        ? String(unwrapped.property.name)
        : undefined;
    if (obj && prop) return `${obj}.${prop}`;
  }
  return undefined;
}

function getPropertyKeyName(keyNode: AstNode): string | undefined {
  if (keyNode.type === "Identifier" && typeof keyNode.name === "string") {
    return keyNode.name;
  }
  if (keyNode.type === "Literal" && (typeof keyNode.value === "string" || typeof keyNode.value === "number")) {
    return String(keyNode.value);
  }
  return undefined;
}

function toPascalCase(value: string): string {
  return value
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join("");
}

interface ImportContext {
  /** local identifier -> canonical provider prefix ("alchemy" | "cloudflare" | "aws" | "gcp" | "docker" | "effect") */
  namespaceMap: Map<string, string>;
  /** local named import -> canonical resource path or symbol */
  namedImportMap: Map<string, string>;
  /** local identifier -> display name, for Alchemy providers alchesec has no catalog for */
  otherProviders: Map<string, string>;
  detectedVersion: AlchemyVersion;
}

function mapSourceToProvider(source: string): string | undefined {
  const s = source.toLowerCase();
  if (s === "alchemy" || s.startsWith("alchemy/output") || s.startsWith("alchemy/input") || s.startsWith("alchemy/removalpolicy") || s.startsWith("alchemy/stage")) {
    return "alchemy";
  }
  if (s === "@alchemy.run/cloudflare" || s === "alchemy/cloudflare") return "cloudflare";
  if (s === "@alchemy.run/aws" || s === "alchemy/aws") return "aws";
  if (s === "@alchemy.run/gcp" || s === "alchemy/gcp") return "gcp";
  if (s === "@alchemy.run/docker" || s === "alchemy/docker") return "docker";
  if (s === "effect" || s.startsWith("effect/")) return "effect";
  return undefined;
}

const PROVIDER_DISPLAY_NAMES: Record<string, string> = {
  cloudflare: "Cloudflare",
  aws: "AWS",
  gcp: "GCP",
  docker: "Docker",
};

/** `@alchemy.run/*` and `alchemy/*` modules that model code or run locally, not cloud resources. */
const NON_CLOUD_MODULES = new Set(
  "ai domain drizzle effect-cluster esbuild fs git node-utils ontology opencode os pi rivet sql state test workerd".split(" "),
);

/** Calls that look like resources but only bind a Worker or function to a platform capability. */
const BINDING_ONLY_TYPES = new Set([
  "AWS.Bedrock.LanguageModel",
  "Cloudflare.AnalyticsEngine.Dataset",
  "Cloudflare.Browser",
  "Cloudflare.Email.SendEmail",
  "Cloudflare.Images.Images",
  "Cloudflare.RateLimit",
  "Cloudflare.SqlMigrations",
  "Cloudflare.WorkerLoader",
  "Cloudflare.Workers.SecretKey",
  "GCP.AIPlatform.GenerateContent",
]);

/**
 * Names the resource type a call creates when the provider is known but the type is not.
 * Resources take a string ID first; bindings and helpers take a resource, or are lowercase.
 */
function uncoveredResourceType(chain: string, canonical: string, imports: ImportContext): string | undefined {
  const [root = "", ...path] = chain.split(".");
  const other = imports.otherProviders.get(root);
  const [provider = "", ...canonicalPath] = canonical.split(".");
  const isImported = imports.namespaceMap.has(root) || imports.namedImportMap.has(root);
  const type = other
    ? [other, ...path].join(".")
    : isImported && PROVIDER_DISPLAY_NAMES[provider]
      ? [PROVIDER_DISPLAY_NAMES[provider], ...canonicalPath].join(".")
      : undefined;
  return type && /\.[A-Z]\w*$/.test(type) && !BINDING_ONLY_TYPES.has(type) ? type : undefined;
}

function extractImports(program: AstNode): ImportContext {
  const namespaceMap = new Map<string, string>();
  const namedImportMap = new Map<string, string>();
  const otherProviders = new Map<string, string>();
  let sawEffect = false;
  let sawV2Scoped = false;
  let sawV1Named = false;

  const body = Array.isArray(program.body) ? program.body : [];
  for (const stmt of body) {
    if (!isAstNode(stmt) || stmt.type !== "ImportDeclaration") continue;
    const srcNode = stmt.source;
    if (!isAstNode(srcNode) || typeof srcNode.value !== "string") continue;
    const source = srcNode.value;
    const provider = mapSourceToProvider(source);
    if (!provider) {
      // Lowercase subpaths are providers (`alchemy/neon`); PascalCase ones are Alchemy v2 internals.
      const otherName = /^(?:@alchemy\.run|alchemy)\/([a-z][\w-]*)$/.exec(source)?.[1];
      if (!otherName || NON_CLOUD_MODULES.has(otherName)) continue;
      const displayName = otherName.charAt(0).toUpperCase() + otherName.slice(1);
      for (const spec of Array.isArray(stmt.specifiers) ? stmt.specifiers : []) {
        if (!isAstNode(spec) || !isAstNode(spec.local)) continue;
        const imported = isAstNode(spec.imported) ? `.${String(spec.imported.name)}` : "";
        otherProviders.set(String(spec.local.name), `${displayName}${imported}`);
      }
      continue;
    }

    if (provider === "effect") sawEffect = true;
    if (source.startsWith("@alchemy.run/") || /alchemy\/[A-Z]/.test(source)) {
      sawV2Scoped = true;
    }

    const specifiers = Array.isArray(stmt.specifiers) ? stmt.specifiers : [];
    for (const spec of specifiers) {
      if (!isAstNode(spec)) continue;
      const localName =
        isAstNode(spec.local) && typeof spec.local.name === "string"
          ? spec.local.name
          : undefined;
      if (!localName) continue;

      if (spec.type === "ImportNamespaceSpecifier" || spec.type === "ImportDefaultSpecifier") {
        namespaceMap.set(localName, provider);
      } else if (spec.type === "ImportSpecifier") {
        const importedName =
          isAstNode(spec.imported) && typeof spec.imported.name === "string"
            ? spec.imported.name
            : localName;
        if (provider === "cloudflare" || provider === "aws" || provider === "gcp" || provider === "docker") {
          namedImportMap.set(localName, `${provider}.${importedName}`);
          if (source === "alchemy/cloudflare" || source === "alchemy/aws" || source === "alchemy/gcp") {
            sawV1Named = true;
          }
        } else {
          namedImportMap.set(localName, `${provider}.${importedName}`);
        }
      }
    }
  }

  let detectedVersion: AlchemyVersion = "unknown";
  if (sawV2Scoped || sawEffect) detectedVersion = "v2";
  else if (sawV1Named || namespaceMap.size > 0) detectedVersion = "v1";

  return { namespaceMap, namedImportMap, otherProviders, detectedVersion };
}

function resolveCanonicalCallPath(
  chain: string,
  imports: ImportContext,
): string {
  const parts = chain.split(".");
  const first = parts[0];
  if (!first) return chain;

  const ns = imports.namespaceMap.get(first);
  if (ns) {
    return [ns, ...parts.slice(1)].join(".");
  }
  const named = imports.namedImportMap.get(first);
  if (named) {
    return [named, ...parts.slice(1)].join(".");
  }
  return chain;
}

interface EvalContext {
  filePath: string;
  source: string;
  constEnv: Map<string, PropertyValue>;
  localHelpers: Map<string, LocalHelperDef>;
  depth: number;
}

function resolveMemberFromPropVal(
  base: PropertyValue | undefined,
  propName: string,
): PropertyValue | undefined {
  if (!base) return undefined;
  if (base.kind === "object" && base.properties) {
    return base.properties[propName];
  }
  if (base.kind === "array" && base.items) {
    const idx = Number(propName);
    if (Number.isInteger(idx) && idx >= 0 && idx < base.items.length) {
      return base.items[idx];
    }
  }
  return undefined;
}

function propValToBoolean(val: PropertyValue | undefined): boolean | undefined {
  if (!val) return undefined;
  if (val.kind === "literal") {
    if (typeof val.value === "boolean") return val.value;
    if (typeof val.value === "string") return val.value.length > 0;
    if (typeof val.value === "number") return val.value !== 0;
    if (val.value === null || val.value === undefined) return false;
  }
  if (val.kind === "object") return true;
  if (val.kind === "array") return true;
  return undefined;
}

function propValToDisplayString(val: PropertyValue | undefined): string | undefined {
  if (!val) return undefined;
  if (val.kind === "literal" && (typeof val.value === "string" || typeof val.value === "number" || typeof val.value === "boolean")) {
    return String(val.value);
  }
  if (val.kind === "reference" && typeof val.value === "string") {
    return val.value;
  }
  return undefined;
}

function extractPropertyValue(
  rawNode: AstNode,
  ctx: EvalContext,
): PropertyValue {
  const node = unwrapExpr(rawNode) ?? rawNode;
  const span =
    typeof node.start === "number" && typeof node.end === "number"
      ? createSpan(ctx.filePath, ctx.source, node.start, node.end)
      : undefined;
  const raw =
    typeof node.start === "number" && typeof node.end === "number"
      ? ctx.source.slice(node.start, node.end)
      : undefined;

  if (ctx.depth > 12) {
    return { kind: "dynamic", raw, span };
  }

  if (node.type === "Literal") {
    return { kind: "literal", value: node.value, raw, span };
  }

  if (node.type === "TaggedTemplateExpression" && isAstNode(node.quasi)) {
    return extractPropertyValue(node.quasi, ctx);
  }

  if (node.type === "TemplateLiteral") {
    const quasis = Array.isArray(node.quasis) ? node.quasis : [];
    const expressions = Array.isArray(node.expressions) ? node.expressions : [];
    if (expressions.length === 0 && quasis.length === 1 && isAstNode(quasis[0])) {
      const qv = quasis[0].value as { cooked?: string; raw?: string } | undefined;
      const val = qv?.cooked ?? qv?.raw;
      return { kind: "literal", value: val, raw, span };
    }
    let out = "";
    let allResolved = true;
    for (let i = 0; i < quasis.length; i++) {
      const q = quasis[i];
      if (isAstNode(q) && typeof q.value === "object" && q.value !== null) {
        const qv = q.value as { cooked?: string; raw?: string };
        const text = qv.cooked ?? qv.raw;
        if (typeof text === "string") out += text;
      }
      if (i < expressions.length && isAstNode(expressions[i])) {
        const evaluated = extractPropertyValue(expressions[i]!, { ...ctx, depth: ctx.depth + 1 });
        const str = propValToDisplayString(evaluated);
        if (str !== undefined) {
          out += str;
        } else if (evaluated.raw) {
          out += evaluated.raw;
          allResolved = false;
        } else {
          allResolved = false;
        }
      }
    }
    if (allResolved) {
      return { kind: "literal", value: out, raw: out, span };
    }
    return { kind: "dynamic", value: out, raw: out || raw, span };
  }

  if (node.type === "UnaryExpression" && isAstNode(node.argument)) {
    const inner = extractPropertyValue(node.argument, { ...ctx, depth: ctx.depth + 1 });
    if (node.operator === "!" && inner.kind === "literal" && typeof inner.value === "boolean") {
      return { kind: "literal", value: !inner.value, raw, span };
    }
    if (node.operator === "-" && inner.kind === "literal" && typeof inner.value === "number") {
      return { kind: "literal", value: -inner.value, raw, span };
    }
  }

  if (node.type === "BinaryExpression" && isAstNode(node.left) && isAstNode(node.right)) {
    const left = extractPropertyValue(node.left, { ...ctx, depth: ctx.depth + 1 });
    const right = extractPropertyValue(node.right, { ...ctx, depth: ctx.depth + 1 });
    if (node.operator === "===" || node.operator === "==") {
      const lUndef = left.kind === "reference" && left.value === "undefined";
      const rUndef = right.kind === "reference" && right.value === "undefined";
      if (lUndef || rUndef) {
        const other = lUndef ? right : left;
        if (other.kind === "literal") {
          return { kind: "literal", value: other.value === undefined, raw, span };
        }
      }
      if (left.kind === "literal" && right.kind === "literal") {
        return { kind: "literal", value: left.value === right.value, raw, span };
      }
    }
    if (node.operator === "!==" || node.operator === "!=") {
      const lUndef = left.kind === "reference" && left.value === "undefined";
      const rUndef = right.kind === "reference" && right.value === "undefined";
      if (lUndef || rUndef) {
        const other = lUndef ? right : left;
        if (other.kind === "literal") {
          return { kind: "literal", value: other.value !== undefined, raw, span };
        }
      }
      if (left.kind === "literal" && right.kind === "literal") {
        return { kind: "literal", value: left.value !== right.value, raw, span };
      }
    }
    if (node.operator === "+" && left.kind === "literal" && right.kind === "literal") {
      if (typeof left.value === "string" || typeof right.value === "string") {
        return { kind: "literal", value: `${String(left.value)}${String(right.value)}`, raw, span };
      }
      if (typeof left.value === "number" && typeof right.value === "number") {
        return { kind: "literal", value: left.value + right.value, raw, span };
      }
    }
  }

  if (node.type === "LogicalExpression" && isAstNode(node.left) && isAstNode(node.right)) {
    const left = extractPropertyValue(node.left, { ...ctx, depth: ctx.depth + 1 });
    const right = extractPropertyValue(node.right, { ...ctx, depth: ctx.depth + 1 });
    if (node.operator === "??") {
      if (left.kind === "literal" && left.value !== undefined && left.value !== null) {
        return left;
      }
      if (left.kind === "literal" && (left.value === undefined || left.value === null)) {
        return right;
      }
      if (left.kind === "object" || left.kind === "array") return left;
      return { kind: "dynamic", raw, span };
    }
    if (node.operator === "||") {
      const lb = propValToBoolean(left);
      if (lb === true) return left;
      if (lb === false) return right;
      const rb = propValToBoolean(right);
      if (rb === true) return right;
    }
    if (node.operator === "&&") {
      const lb = propValToBoolean(left);
      if (lb === false) return { kind: "literal", value: false, raw, span };
      if (lb === true) return right;
    }
  }

  if (
    node.type === "ConditionalExpression" &&
    isAstNode(node.test) &&
    isAstNode(node.consequent) &&
    isAstNode(node.alternate)
  ) {
    const testVal = extractPropertyValue(node.test, { ...ctx, depth: ctx.depth + 1 });
    const boolTest = propValToBoolean(testVal);
    if (boolTest === true) {
      return extractPropertyValue(node.consequent, { ...ctx, depth: ctx.depth + 1 });
    }
    if (boolTest === false) {
      return extractPropertyValue(node.alternate, { ...ctx, depth: ctx.depth + 1 });
    }
    // If test is dynamic (e.g. `settings.adopted`), prefer non-empty object branch if the other is `{}`
    const consVal = extractPropertyValue(node.consequent, { ...ctx, depth: ctx.depth + 1 });
    const altVal = extractPropertyValue(node.alternate, { ...ctx, depth: ctx.depth + 1 });
    if (
      consVal.kind === "object" &&
      altVal.kind === "object" &&
      Object.keys(altVal.properties ?? {}).length === 0
    ) {
      return consVal;
    }
    if (
      consVal.kind === "object" &&
      altVal.kind === "object" &&
      Object.keys(consVal.properties ?? {}).length === 0
    ) {
      return altVal;
    }
    return { kind: "dynamic", raw, span };
  }

  if (node.type === "Identifier" && typeof node.name === "string") {
    if (node.name === "undefined") {
      return { kind: "literal", value: undefined, raw, span };
    }
    const known = ctx.constEnv.get(node.name);
    if (known) return { ...known, span: span ?? known.span };
    return { kind: "reference", value: node.name, raw, span };
  }

  if (node.type === "MemberExpression" && isAstNode(node.object) && isAstNode(node.property)) {
    const chain = getMemberChain(node);
    if (chain) {
      if (chain.startsWith("process.env.") || chain.startsWith("Bun.env.")) {
        const envVarName = chain.split(".").slice(2).join(".");
        return { kind: "env", envVarName, isRedacted: false, raw, span };
      }
      if (chain.startsWith("Alchemy.RemovalPolicy.") || chain.startsWith("RemovalPolicy.")) {
        const policyVal = chain.split(".").pop()?.toLowerCase();
        return { kind: "literal", value: policyVal, raw, span };
      }
    }

    const baseVal = extractPropertyValue(node.object, { ...ctx, depth: ctx.depth + 1 });
    let propKey: string | undefined;
    if (!node.computed && node.property.type === "Identifier" && typeof node.property.name === "string") {
      propKey = node.property.name;
    } else if (node.computed) {
      const keyVal = extractPropertyValue(node.property, { ...ctx, depth: ctx.depth + 1 });
      propKey = propValToDisplayString(keyVal);
    }

    if (propKey !== undefined) {
      const resolved = resolveMemberFromPropVal(baseVal, propKey);
      if (resolved) {
        return { ...resolved, span: span ?? resolved.span };
      }
      if (baseVal.kind === "object" && baseVal.properties && !(propKey in baseVal.properties)) {
        return { kind: "literal", value: undefined, raw, span };
      }
      // If object is an `accounts` reference (`accounts[spec.account].email`), produce resolved reference `accounts.<key>.email`
      if (baseVal.kind === "reference" && typeof baseVal.value === "string") {
        return { kind: "reference", value: `${baseVal.value}.${propKey}`, raw: `${baseVal.value}.${propKey}`, span };
      }
    }

    if (chain) {
      return { kind: "reference", value: chain, raw, span };
    }
  }

  if (node.type === "CallExpression" && isAstNode(node.callee)) {
    const chain = getMemberChain(node.callee);
    const args = Array.isArray(node.arguments) ? node.arguments : [];
    if (chain) {
      const lower = chain.toLowerCase();
      if (
        lower.includes("alchemy.secret") ||
        lower.includes("config.redacted") ||
        lower.includes("redacted.make") ||
        lower.endsWith(".secret")
      ) {
        return { kind: "redacted", isRedacted: true, raw, span };
      }
      if (lower === "pascal" && args.length >= 1 && isAstNode(args[0])) {
        const argVal = extractPropertyValue(args[0], { ...ctx, depth: ctx.depth + 1 });
        const s = propValToDisplayString(argVal);
        if (s !== undefined) {
          return { kind: "literal", value: toPascalCase(s), raw, span };
        }
      }
      if (lower === "logicalid" && args.length >= 1 && isAstNode(args[0])) {
        const argVal = extractPropertyValue(args[0], { ...ctx, depth: ctx.depth + 1 });
        const s = propValToDisplayString(argVal);
        if (s !== undefined) {
          return { kind: "literal", value: toPascalCase(s.toLowerCase()), raw, span };
        }
      }
      if (lower === "servicelogicalid" && args.length >= 1 && isAstNode(args[0])) {
        const argVal = extractPropertyValue(args[0], { ...ctx, depth: ctx.depth + 1 });
        const s = propValToDisplayString(argVal);
        if (s !== undefined) {
          return { kind: "literal", value: `Service${toPascalCase(s)}`, raw, span };
        }
      }
      // Support `CONST_ARRAY.includes(val)` inside expanded loops (e.g. `SCHEDULER_SECRETS.includes(secretId)`)
      if (
        node.callee.type === "MemberExpression" &&
        !node.callee.computed &&
        isAstNode(node.callee.object) &&
        isAstNode(node.callee.property) &&
        node.callee.property.type === "Identifier" &&
        node.callee.property.name === "includes" &&
        args.length >= 1 &&
        isAstNode(args[0])
      ) {
        const arrVal = extractPropertyValue(node.callee.object, { ...ctx, depth: ctx.depth + 1 });
        const needleVal = extractPropertyValue(args[0], { ...ctx, depth: ctx.depth + 1 });
        if (arrVal.kind === "array" && arrVal.items && needleVal.kind === "literal") {
          const found = arrVal.items.some(
            (item) => item.kind === "literal" && item.value === needleVal.value,
          );
          return { kind: "literal", value: found, raw, span };
        }
      }
      // Evaluate local pure object/value helpers (e.g. `settingsOf(spec, settings)`, `declaredVpcAccess(spec.networkTier)`)
      const helper = ctx.localHelpers.get(chain);
      if (helper) {
        const scopedEnv = new Map(ctx.constEnv);
        for (let i = 0; i < helper.params.length; i++) {
          const paramName = helper.params[i]!;
          if (i < args.length && isAstNode(args[i])) {
            scopedEnv.set(paramName, extractPropertyValue(args[i]!, { ...ctx, depth: ctx.depth + 1 }));
          }
        }
        return extractPropertyValue(helper.returnExpr, {
          ...ctx,
          constEnv: scopedEnv,
          depth: ctx.depth + 1,
        });
      }
    }
    return { kind: "dynamic", raw, span };
  }

  if (node.type === "ObjectExpression") {
    const properties: Record<string, PropertyValue> = {};
    const props = Array.isArray(node.properties) ? node.properties : [];
    for (const prop of props) {
      if (!isAstNode(prop)) continue;
      if (prop.type === "SpreadElement" && isAstNode(prop.argument)) {
        const spreadVal = extractPropertyValue(prop.argument, { ...ctx, depth: ctx.depth + 1 });
        if (spreadVal.kind === "object" && spreadVal.properties) {
          for (const [k, v] of Object.entries(spreadVal.properties)) {
            properties[k] = v;
          }
        }
        continue;
      }
      if (prop.type !== "Property") continue;
      const key = isAstNode(prop.key) ? getPropertyKeyName(prop.key) : undefined;
      if (!key || !isAstNode(prop.value)) continue;
      properties[key] = extractPropertyValue(prop.value, { ...ctx, depth: ctx.depth + 1 });
    }
    return { kind: "object", properties, raw, span };
  }

  if (node.type === "ArrayExpression") {
    const elements = Array.isArray(node.elements) ? node.elements : [];
    const items: PropertyValue[] = [];
    for (const el of elements) {
      if (!isAstNode(el)) continue;
      if (el.type === "SpreadElement" && isAstNode(el.argument)) {
        const spreadVal = extractPropertyValue(el.argument, { ...ctx, depth: ctx.depth + 1 });
        if (spreadVal.kind === "array" && spreadVal.items) {
          items.push(...spreadVal.items);
        }
        continue;
      }
      items.push(extractPropertyValue(el, { ...ctx, depth: ctx.depth + 1 }));
    }
    return { kind: "array", items, raw, span };
  }

  return { kind: "dynamic", raw, span };
}

function classifyBindingPrivilege(symbolName: string): PrivilegeLevel {
  const s = symbolName.toLowerCase();
  if (s.includes("admin") || s.includes("fullaccess") || s.includes("wildcard") || s.includes("*")) {
    return "admin";
  }
  if (
    s.includes("readwrite") ||
    s.includes("querydatabase") ||
    (s.includes("read") && s.includes("write"))
  ) {
    return "read-write";
  }
  if (
    s.includes("write") ||
    s.includes("put") ||
    s.includes("delete") ||
    s.includes("send")
  ) {
    return "write";
  }
  if (s.includes("readonly") || s.includes("getobject") || s.includes("read")) {
    return "read";
  }
  if (s.includes("invoke") || s.includes("connect")) return "invoke";
  return "unknown";
}

function inspectHandlerBody(
  handlerNode: AstNode,
  filePath: string,
  source: string,
  varToResourceId: Map<string, string>,
): {
  signals: NonNullable<ResourceNode["handlerSignals"]>;
  bindings: Array<{
    toResourceId: string;
    grantedPrivilege: PrivilegeLevel;
    bindingSymbol?: string;
    observedOperations: string[];
    span?: ReturnType<typeof createSpan>;
  }>;
} {
  const signals: NonNullable<ResourceNode["handlerSignals"]> = {
    kvWritesWithoutTtl: [],
    observedOperationsByTarget: {},
  };

  const handleVarToTarget = new Map<string, string>();
  const bindingMap = new Map<
    string,
    {
      toResourceId: string;
      grantedPrivilege: PrivilegeLevel;
      bindingSymbol?: string;
      observedOperations: Set<string>;
      span?: ReturnType<typeof createSpan>;
    }
  >();

  const rawText =
    typeof handlerNode.start === "number" && typeof handlerNode.end === "number"
      ? source.slice(handlerNode.start, handlerNode.end)
      : "";

  if (/Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']/i.test(rawText)) {
    signals.hasWildcardCors = true;
  }
  if (
    /Access-Control-Allow-Credentials["']?\s*[:=,]\s*["']true["']/i.test(rawText) ||
    /Authorization/i.test(rawText)
  ) {
    signals.hasCorsCredentials = true;
  }
  if (/text\/html|HttpServerResponse\.html|<html/i.test(rawText)) {
    signals.servesHtml = true;
  }
  if (
    /Content-Security-Policy|Strict-Transport-Security|X-Content-Type-Options/i.test(rawText)
  ) {
    signals.setsSecurityHeaders = true;
  }
  if (
    /Cloudflare\.Access|verifyJwt|requireAuth|authMiddleware|authenticate|CF-Access-Jwt-Assertion|Bearer |SessionGuard|withAuth|authorize\(/i.test(
      rawText,
    )
  ) {
    signals.hasAuthGuard = true;
  }
  if (/Turnstile|RateLimit|rateLimiter|Ratelimit/i.test(rawText)) {
    signals.hasRateLimitOrTurnstile = true;
  }

  walkAst(handlerNode, (n) => {
    if (
      n.type === "VariableDeclarator" &&
      isAstNode(n.id) &&
      n.id.type === "Identifier" &&
      typeof n.id.name === "string" &&
      isAstNode(n.init)
    ) {
      const handleName = n.id.name;
      const expr =
        n.init.type === "YieldExpression" || n.init.type === "AwaitExpression"
          ? (n.init.argument as AstNode | undefined)
          : n.init;

      if (isAstNode(expr) && expr.type === "CallExpression" && isAstNode(expr.callee)) {
        const chain = getMemberChain(expr.callee);
        const args = Array.isArray(expr.arguments) ? expr.arguments : [];
        const firstArg = isAstNode(args[0]) ? args[0] : undefined;
        if (chain && firstArg && firstArg.type === "Identifier" && typeof firstArg.name === "string") {
          const targetId = varToResourceId.get(firstArg.name) ?? firstArg.name;
          const priv = classifyBindingPrivilege(chain);
          handleVarToTarget.set(handleName, targetId);
          const existing = bindingMap.get(targetId) ?? {
            toResourceId: targetId,
            grantedPrivilege: priv,
            bindingSymbol: chain,
            observedOperations: new Set<string>(),
            span:
              typeof expr.start === "number" && typeof expr.end === "number"
                ? createSpan(filePath, source, expr.start, expr.end)
                : undefined,
          };
          if (priv !== "unknown") {
            existing.grantedPrivilege = priv;
            existing.bindingSymbol = chain;
          }
          bindingMap.set(targetId, existing);
        }
      }
    }

    if (n.type === "CallExpression" && isAstNode(n.callee)) {
      const chain = getMemberChain(n.callee);
      const args = Array.isArray(n.arguments) ? n.arguments : [];
      if (chain && /provide/i.test(chain)) {
        for (const arg of args) {
          if (!isAstNode(arg)) continue;
          const argChain = getMemberChain(arg);
          if (argChain && /Binding/i.test(argChain)) {
            const priv = classifyBindingPrivilege(argChain);
            for (const entry of bindingMap.values()) {
              if (priv !== "unknown") {
                entry.grantedPrivilege = priv;
                entry.bindingSymbol = argChain;
                if (typeof arg.start === "number" && typeof arg.end === "number") {
                  entry.span = createSpan(filePath, source, arg.start, arg.end);
                }
              }
            }
          }
        }
      }

      if (n.callee.type === "MemberExpression" && isAstNode(n.callee.object) && isAstNode(n.callee.property)) {
        const objName =
          n.callee.object.type === "Identifier" && typeof n.callee.object.name === "string"
            ? n.callee.object.name
            : undefined;
        const methodName =
          n.callee.property.type === "Identifier" && typeof n.callee.property.name === "string"
            ? n.callee.property.name
            : undefined;

        if (objName && methodName) {
          const targetId = handleVarToTarget.get(objName);
          if (targetId) {
            const entry = bindingMap.get(targetId);
            entry?.observedOperations.add(methodName);
            const ops = signals.observedOperationsByTarget![targetId] ?? [];
            if (!ops.includes(methodName)) ops.push(methodName);
            signals.observedOperationsByTarget![targetId] = ops;
          }

          if (methodName === "put" && args.length >= 2) {
            const keyArg = isAstNode(args[0]) ? args[0] : undefined;
            const optsArg = isAstNode(args[2]) ? args[2] : undefined;
            const keyRaw =
              keyArg && typeof keyArg.start === "number" && typeof keyArg.end === "number"
                ? source.slice(keyArg.start, keyArg.end)
                : "";
            if (/(token|session|secret|auth|otp|jwt|apikey)/i.test(keyRaw)) {
              const optsText =
                optsArg && typeof optsArg.start === "number" && typeof optsArg.end === "number"
                  ? source.slice(optsArg.start, optsArg.end)
                  : "";
              if (!/expirationTtl|expiration/i.test(optsText)) {
                signals.kvWritesWithoutTtl?.push({
                  key: keyRaw,
                  span:
                    typeof n.start === "number" && typeof n.end === "number"
                      ? createSpan(filePath, source, n.start, n.end)
                      : undefined,
                });
              }
            }
          }
        }
      }
    }
  });

  return {
    signals,
    bindings: [...bindingMap.values()].map((b) => ({
      ...b,
      observedOperations: [...b.observedOperations],
    })),
  };
}

function extractSimpleReturnExpression(fnNode: AstNode): AstNode | undefined {
  if (!isAstNode(fnNode.body)) return undefined;
  if (fnNode.body.type !== "BlockStatement") {
    return unwrapExpr(fnNode.body);
  }
  const stmts = Array.isArray(fnNode.body.body) ? fnNode.body.body : [];
  if (stmts.length === 1 && isAstNode(stmts[0]) && stmts[0].type === "ReturnStatement" && isAstNode(stmts[0].argument)) {
    return unwrapExpr(stmts[0].argument);
  }
  return undefined;
}

function collectLocalHelpers(
  program: AstNode,
): {
  localHelpers: Map<string, LocalHelperDef>;
  arrayHelpers: Map<string, ArrayHelperMeta>;
  removalHelpers: Map<string, "retain" | "protect">;
} {
  const localHelpers = new Map<string, LocalHelperDef>();
  const arrayHelpers = new Map<string, ArrayHelperMeta>();
  const removalHelpers = new Map<string, "retain" | "protect">();

  const inspectFn = (name: string, fnNode: AstNode, sourceText?: string) => {
    const rawFnText = sourceText ?? "";
    if (/RemovalPolicy\.protect\s*\(/.test(rawFnText)) {
      removalHelpers.set(name, "protect");
    } else if (/RemovalPolicy\.retain\s*\(/.test(rawFnText)) {
      removalHelpers.set(name, "retain");
    }

    const params = (Array.isArray(fnNode.params) ? fnNode.params : [])
      .map((p) => (isAstNode(p) && p.type === "Identifier" && typeof p.name === "string" ? p.name : ""))
      .filter(Boolean);

    const ret = extractSimpleReturnExpression(fnNode);
    if (ret) {
      if (ret.type === "ObjectExpression" || ret.type === "TemplateLiteral" || ret.type === "BinaryExpression") {
        localHelpers.set(name, { params, returnExpr: ret });
      }
      // Recognize helpers returning `Object.entries(CONST_MAP).map(...)` (e.g. `serviceSpecs(settings)`)
      const entriesMatch = /Object\.entries\s*\(\s*([A-Za-z0-9_]+)\s*\)/.exec(rawFnText);
      if (entriesMatch?.[1] && !rawFnText.includes("Object.keys")) {
        arrayHelpers.set(name, { backingConst: entriesMatch[1], shape: "entries" });
      }
    }
  };

  const body = Array.isArray(program.body) ? program.body : [];
  for (const rawStmt of body) {
    if (!isAstNode(rawStmt)) continue;
    const stmt =
      rawStmt.type === "ExportNamedDeclaration" && isAstNode(rawStmt.declaration)
        ? rawStmt.declaration
        : rawStmt;

    if (stmt.type === "FunctionDeclaration" && isAstNode(stmt.id) && typeof stmt.id.name === "string") {
      inspectFn(stmt.id.name, stmt);
    } else if (stmt.type === "VariableDeclaration" && Array.isArray(stmt.declarations)) {
      for (const decl of stmt.declarations) {
        if (!isAstNode(decl) || !isAstNode(decl.id) || decl.id.type !== "Identifier" || typeof decl.id.name !== "string") {
          continue;
        }
        const init = isAstNode(decl.init) ? unwrapExpr(decl.init) : undefined;
        if (init && (init.type === "ArrowFunctionExpression" || init.type === "FunctionExpression")) {
          inspectFn(decl.id.name, init);
        }
      }
    }
  }

  return { localHelpers, arrayHelpers, removalHelpers };
}

export function collectProjectContextFromFile(
  filePath: string,
  source: string,
  projectCtx: ProjectExtractionContext,
  parseFn: SourceParserFn,
): void {
  const parsed = parseFn(filePath, source);
  const program = parsed.program as unknown as AstNode;
  const constEnv = new Map(projectCtx.constValues);
  const { localHelpers } = collectLocalHelpers(program);

  const body = Array.isArray(program.body) ? program.body : [];
  for (const rawStmt of body) {
    if (!isAstNode(rawStmt)) continue;
    const isExported = rawStmt.type === "ExportNamedDeclaration";
    const stmt = isExported && isAstNode(rawStmt.declaration) ? rawStmt.declaration : rawStmt;

    if (stmt.type === "FunctionDeclaration" && isAstNode(stmt.id) && typeof stmt.id.name === "string") {
      if (typeof stmt.start === "number" && typeof stmt.end === "number") {
        const fnText = source.slice(stmt.start, stmt.end);
        if (/RemovalPolicy\.protect\s*\(/.test(fnText)) {
          projectCtx.removalPolicyHelpers.set(stmt.id.name, "protect");
        } else if (/RemovalPolicy\.retain\s*\(/.test(fnText)) {
          projectCtx.removalPolicyHelpers.set(stmt.id.name, "retain");
        }
      }
    }

    if (stmt.type === "VariableDeclaration" && Array.isArray(stmt.declarations)) {
      for (const decl of stmt.declarations) {
        if (
          !isAstNode(decl) ||
          !isAstNode(decl.id) ||
          decl.id.type !== "Identifier" ||
          typeof decl.id.name !== "string" ||
          !isAstNode(decl.init)
        ) {
          continue;
        }
        if (typeof decl.start === "number" && typeof decl.end === "number") {
          const declText = source.slice(decl.start, decl.end);
          if (/RemovalPolicy\.protect\s*\(/.test(declText)) {
            projectCtx.removalPolicyHelpers.set(decl.id.name, "protect");
          } else if (/RemovalPolicy\.retain\s*\(/.test(declText)) {
            projectCtx.removalPolicyHelpers.set(decl.id.name, "retain");
          }
        }
        const unwrapped = unwrapExpr(decl.init);
        if (
          unwrapped &&
          (unwrapped.type === "Literal" ||
            unwrapped.type === "ObjectExpression" ||
            unwrapped.type === "ArrayExpression" ||
            unwrapped.type === "TemplateLiteral" ||
            unwrapped.type === "MemberExpression")
        ) {
          const val = extractPropertyValue(unwrapped, {
            filePath,
            source,
            constEnv,
            localHelpers,
            depth: 0,
          });
          constEnv.set(decl.id.name, val);
          if (isExported) {
            projectCtx.constValues.set(decl.id.name, val);
          }
          // Capture stage config maps (e.g. `const STAGES = { production: { ... }, staging: { ... } }`)
          if (
            val.kind === "object" &&
            val.properties &&
            /stages?/i.test(decl.id.name) &&
            Object.keys(val.properties).some((k) => /^(prod|production|staging|dev)$/i.test(k))
          ) {
            for (const [stageKey, stageObj] of Object.entries(val.properties)) {
              if (stageObj.kind === "object") {
                projectCtx.stageConfigs.set(stageKey.toLowerCase(), stageObj);
              }
            }
          }
        }
      }
    }
  }
}

function bindPatternToEnv(
  pattern: AstNode,
  value: PropertyValue,
  env: Map<string, PropertyValue>,
): void {
  if (pattern.type === "Identifier" && typeof pattern.name === "string") {
    env.set(pattern.name, value);
    return;
  }
  if (pattern.type === "ArrayPattern" && Array.isArray(pattern.elements)) {
    const items = value.kind === "array" ? value.items ?? [] : [];
    for (let i = 0; i < pattern.elements.length; i++) {
      const el = pattern.elements[i];
      if (isAstNode(el) && items[i] !== undefined) {
        bindPatternToEnv(el, items[i]!, env);
      }
    }
    return;
  }
  if (pattern.type === "ObjectPattern" && Array.isArray(pattern.properties)) {
    const props = value.kind === "object" ? value.properties ?? {} : {};
    for (const prop of pattern.properties) {
      if (!isAstNode(prop) || prop.type !== "Property") continue;
      const key = isAstNode(prop.key) ? getPropertyKeyName(prop.key) : undefined;
      if (!key || !isAstNode(prop.value) || props[key] === undefined) continue;
      bindPatternToEnv(prop.value, props[key]!, env);
    }
  }
}

function resolveIterableItems(
  iterNode: AstNode,
  ctx: EvalContext,
  arrayHelpers: Map<string, ArrayHelperMeta>,
  source: string,
): PropertyValue[] | undefined {
  const unwrapped = unwrapExpr(iterNode);
  if (!unwrapped) return undefined;

  // Object.entries(X) / Object.keys(X) / Object.values(X)
  if (unwrapped.type === "CallExpression" && isAstNode(unwrapped.callee)) {
    const chain = getMemberChain(unwrapped.callee);
    const args = Array.isArray(unwrapped.arguments) ? unwrapped.arguments : [];
    if (
      (chain === "Object.entries" || chain === "Object.keys" || chain === "Object.values") &&
      args.length >= 1 &&
      isAstNode(args[0])
    ) {
      const target = extractPropertyValue(args[0], ctx);
      if (target.kind === "object" && target.properties) {
        if (chain === "Object.entries") {
          return Object.entries(target.properties).map(([k, v]) => ({
            kind: "array",
            items: [{ kind: "literal", value: k }, v],
          }));
        }
        if (chain === "Object.keys") {
          return Object.keys(target.properties).map((k) => ({
            kind: "literal",
            value: k,
          }));
        }
        return Object.values(target.properties);
      }
    }

    // Helper returning entries of a backing const map (e.g. `serviceSpecs(settings)` -> `Object.entries(SERVICES)`)
    if (chain) {
      const meta = arrayHelpers.get(chain);
      if (meta) {
        const backing = ctx.constEnv.get(meta.backingConst);
        if (backing?.kind === "object" && backing.properties) {
          if (meta.shape === "entries") {
            return Object.entries(backing.properties).map(([k, v]) => ({
              kind: "array",
              items: [{ kind: "literal", value: k }, v],
            }));
          }
          if (meta.shape === "keys") {
            return Object.keys(backing.properties).map((k) => ({ kind: "literal", value: k }));
          }
          return Object.values(backing.properties);
        }
        if (backing?.kind === "array" && backing.items) {
          return backing.items;
        }
      }
    }
  }

  // Direct array identifier or expression (e.g., `FIREWALL_RULES`, `ACCOUNT_ROLES`, `spec.access`, `spec.invokers ?? []`)
  const evaluated = extractPropertyValue(unwrapped, ctx);
  if (evaluated.kind === "array" && evaluated.items && evaluated.items.length > 0) {
    return evaluated.items;
  }

  // Fallback: detect `keys` / `projectRoles` destructured from `declaredAccounts(settings)` in the same file
  if (unwrapped.type === "Identifier" && typeof unwrapped.name === "string") {
    if (unwrapped.name === "keys" && ctx.constEnv.has("ACCOUNTS")) {
      const acc = ctx.constEnv.get("ACCOUNTS");
      if (acc?.kind === "object" && acc.properties) {
        return Object.keys(acc.properties).map((k) => ({ kind: "literal", value: k }));
      }
    }
    if (unwrapped.name === "projectRoles" && ctx.constEnv.has("PROJECT_ROLES")) {
      const roles = ctx.constEnv.get("PROJECT_ROLES");
      if (roles?.kind === "array" && roles.items) {
        const settingsVal = ctx.constEnv.get("settings");
        const hasConnectorProject = Boolean(
          settingsVal?.kind === "object" &&
            settingsVal.properties?.connectorProjectId?.kind === "literal" &&
            typeof settingsVal.properties.connectorProjectId.value === "string" &&
            settingsVal.properties.connectorProjectId.value.length > 0,
        );
        if (hasConnectorProject && source.includes("connectorProjectId")) {
          // Stage isolates provisioner grants into a separate connector project
          return roles.items.filter((item) => {
            if (item.kind !== "array" || !item.items) return true;
            const roleStr = propValToDisplayString(item.items[1])?.toLowerCase() ?? "";
            const keyStr = propValToDisplayString(item.items[0])?.toLowerCase() ?? "";
            return !(keyStr === "provisioner" && roleStr === "roles/iam.serviceaccountadmin");
          });
        }
        return roles.items;
      }
    }
    if (
      unwrapped.name.toLowerCase().includes("roles") &&
      source.includes("PROJECT_ROLES") &&
      ctx.constEnv.has("PROJECT_ROLES")
    ) {
      const roles = ctx.constEnv.get("PROJECT_ROLES");
      if (roles?.kind === "array" && roles.items) return roles.items;
    }
  }

  return undefined;
}

function detectChainedRemovalPolicy(
  afterSlice: string,
  removalHelpers: Map<string, "retain" | "protect">,
): "retain" | "protect" | undefined {
  const pipeMatch = /^\s*\.pipe\s*\(([^;{}]{0,220})\)/.exec(afterSlice);
  if (!pipeMatch?.[1]) return undefined;
  const pipeArgs = pipeMatch[1];
  if (/\b(?:Alchemy\.|RemovalPolicy\.)?protect\s*\(\s*(?!false\s*\))/.test(pipeArgs)) {
    return "protect";
  }
  if (/\b(?:Alchemy\.|RemovalPolicy\.)?retain\s*\(\s*(?!false\s*\))/.test(pipeArgs)) {
    return "retain";
  }
  for (const [helperName, policy] of removalHelpers.entries()) {
    const escaped = helperName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp(`\\b${escaped}\\s*\\(`).test(pipeArgs)) {
      return policy;
    }
  }
  return undefined;
}

export function extractFileToGraphWithParser(
  filePath: string,
  source: string,
  graph: AlchemyGraph,
  parseFn: SourceParserFn,
  projectCtx?: ProjectExtractionContext,
  targetStage?: string,
): void {
  const parsed = parseFn(filePath, source);
  const program = parsed.program as unknown as AstNode;
  const imports = extractImports(program);

  if (imports.detectedVersion === "v2") {
    graph.detectedVersion = "v2";
  } else if (imports.detectedVersion === "v1" && graph.detectedVersion === "unknown") {
    graph.detectedVersion = "v1";
  }

  const baseConstEnv = new Map<string, PropertyValue>(projectCtx?.constValues ?? []);
  // Bind `settings` to the matching stage config when `--stage <stage>` (or default production) is present in `STAGES`
  if (projectCtx && projectCtx.stageConfigs.size > 0) {
    const requested = (targetStage ?? "production").toLowerCase();
    const stageObj =
      projectCtx.stageConfigs.get(requested) ??
      (requested === "prod" ? projectCtx.stageConfigs.get("production") : undefined) ??
      (requested === "production" ? projectCtx.stageConfigs.get("prod") : undefined);
    if (stageObj) {
      baseConstEnv.set("settings", stageObj);
    }
  }
  const removalHelpers = new Map<string, "retain" | "protect">(
    projectCtx?.removalPolicyHelpers ?? [],
  );

  // Collect local helper functions + removal helpers + array backing helpers in this file
  const { localHelpers, arrayHelpers } = collectLocalHelpers(program);
  // Also inspect full source slices of local functions for array-backing helpers & removal helpers
  const topStmts = Array.isArray(program.body) ? program.body : [];
  for (const rawStmt of topStmts) {
    if (!isAstNode(rawStmt)) continue;
    const stmt =
      rawStmt.type === "ExportNamedDeclaration" && isAstNode(rawStmt.declaration)
        ? rawStmt.declaration
        : rawStmt;
    if (typeof stmt.start === "number" && typeof stmt.end === "number") {
      const text = source.slice(stmt.start, stmt.end);
      let fnName: string | undefined;
      if (stmt.type === "FunctionDeclaration" && isAstNode(stmt.id) && typeof stmt.id.name === "string") {
        fnName = stmt.id.name;
      } else if (
        stmt.type === "VariableDeclaration" &&
        Array.isArray(stmt.declarations) &&
        isAstNode(stmt.declarations[0]) &&
        isAstNode(stmt.declarations[0].id) &&
        stmt.declarations[0].id.type === "Identifier" &&
        typeof stmt.declarations[0].id.name === "string"
      ) {
        fnName = stmt.declarations[0].id.name;
      }
      if (fnName) {
        if (/RemovalPolicy\.protect\s*\(/.test(text)) removalHelpers.set(fnName, "protect");
        else if (/RemovalPolicy\.retain\s*\(/.test(text)) removalHelpers.set(fnName, "retain");
        const entriesMatch = /Object\.entries\s*\(\s*([A-Za-z0-9_]+)\s*\)/.exec(text);
        if (entriesMatch?.[1] && !arrayHelpers.has(fnName)) {
          arrayHelpers.set(fnName, { backingConst: entriesMatch[1], shape: "entries" });
        } else {
          // Recognize array-filtering wrappers like `export function declaredSecretIds(...) { return SECRET_IDS.filter(...) }`
          const filterMatch = /\breturn\s+([A-Z][A-Z0-9_]+)\s*\.(?:filter|map|slice)\s*\(/.exec(text);
          if (filterMatch?.[1] && !arrayHelpers.has(fnName)) {
            arrayHelpers.set(fnName, { backingConst: filterMatch[1], shape: "array" });
          }
        }
      }
    }
  }

  // Pass 1: Single-file constant propagation (respecting `as const` & spreads!)
  const varToResourceId = new Map<string, string>();
  let fileUsesSecrets = false;

  walkAst(program, (n) => {
    if (
      n.type === "VariableDeclarator" &&
      isAstNode(n.id) &&
      n.id.type === "Identifier" &&
      typeof n.id.name === "string" &&
      isAstNode(n.init)
    ) {
      const unwrapped = unwrapExpr(n.init);
      if (
        unwrapped &&
        (unwrapped.type === "Literal" ||
          unwrapped.type === "ObjectExpression" ||
          unwrapped.type === "ArrayExpression" ||
          unwrapped.type === "TemplateLiteral" ||
          unwrapped.type === "MemberExpression")
      ) {
        baseConstEnv.set(
          n.id.name,
          extractPropertyValue(unwrapped, {
            filePath,
            source,
            constEnv: baseConstEnv,
            localHelpers,
            depth: 0,
          }),
        );
      }
    }
  });

  if (/(alchemy\.secret|Config\.redacted|Config\.Redacted|Redacted\.make|process\.env\.\w*(SECRET|KEY|TOKEN|PASSWORD))/i.test(source)) {
    fileUsesSecrets = true;
  }

  // Pass 2: Identify variable declarations holding Alchemy resources first
  const callToVarName = new Map<number, string>();
  walkAst(program, (n) => {
    if (
      n.type === "VariableDeclarator" &&
      isAstNode(n.id) &&
      n.id.type === "Identifier" &&
      typeof n.id.name === "string" &&
      isAstNode(n.init)
    ) {
      const inner =
        n.init.type === "AwaitExpression" || n.init.type === "YieldExpression"
          ? (n.init.argument as AstNode | undefined)
          : n.init;
      if (isAstNode(inner) && inner.type === "CallExpression" && typeof inner.start === "number") {
        callToVarName.set(inner.start, n.id.name);
      }
    }
  });

  const MAX_LOOP_ITEMS = 128;
  // Collect exported top-level VariableDeclarators and locally-called function names so we NEVER defer
  // exported module builders (like `export const registry = (settings, accounts) => ...`) that are called from other files!
  const exportedDeclarators = new Set<AstNode>();
  for (const rawStmt of topStmts) {
    if (
      isAstNode(rawStmt) &&
      rawStmt.type === "ExportNamedDeclaration" &&
      isAstNode(rawStmt.declaration) &&
      rawStmt.declaration.type === "VariableDeclaration" &&
      Array.isArray(rawStmt.declaration.declarations)
    ) {
      for (const decl of rawStmt.declaration.declarations) {
        if (isAstNode(decl)) exportedDeclarators.add(decl);
      }
    }
  }
  const locallyCalledNames = new Set<string>();
  walkAst(program, (n) => {
    if (
      n.type === "CallExpression" &&
      isAstNode(n.callee) &&
      n.callee.type === "Identifier" &&
      typeof n.callee.name === "string"
    ) {
      locallyCalledNames.add(n.callee.name);
    }
  });

  // Track non-exported local helper functions that are actually invoked inside this file
  // (e.g. `const grantOnProject = (projectName, key, role) => IAM.Member(...)`)
  const scopedResourceHelpers = new Map<string, AstNode>();
  const deferredHelperNodes = new Set<AstNode>();
  walkAst(program, (n) => {
    if (
      n.type === "VariableDeclarator" &&
      !exportedDeclarators.has(n) &&
      isAstNode(n.id) &&
      n.id.type === "Identifier" &&
      typeof n.id.name === "string" &&
      locallyCalledNames.has(n.id.name) &&
      isAstNode(n.init)
    ) {
      const init = unwrapExpr(n.init);
      if (init && (init.type === "ArrowFunctionExpression" || init.type === "FunctionExpression")) {
        const fnText =
          typeof init.start === "number" && typeof init.end === "number"
            ? source.slice(init.start, init.end)
            : "";
        if (/\bIAM\.Member\s*\(|\bRun\.Service\s*\(|\bStorage\.Bucket\s*\(|\bCompute\./.test(fnText)) {
          const params = Array.isArray(init.params) ? init.params : [];
          if (params.length >= 2 && fnText.length < 600) {
            scopedResourceHelpers.set(n.id.name, init);
            deferredHelperNodes.add(init);
          }
        }
      }
    }
  });

  // Scoped recursive walker that expands data-driven loops (`Effect.forEach`, `for..of`) and respects static `if` guards!
  function visitNode(node: unknown, env: Map<string, PropertyValue>, loopDepth: number): void {
    if (!isAstNode(node)) return;
    if (deferredHelperNodes.has(node)) return;

    const evalCtx: EvalContext = {
      filePath,
      source,
      constEnv: env,
      localHelpers,
      depth: 0,
    };

    // Respect static `if (spec.publicRead)` / `if (spec.iap || spec.iapInvoker)` guards inside expanded loops
    if (node.type === "IfStatement" && isAstNode(node.test)) {
      if (loopDepth > 0) {
        const testVal = extractPropertyValue(node.test, evalCtx);
        const boolVal = propValToBoolean(testVal);
        if (boolVal === true) {
          visitNode(node.consequent, env, loopDepth);
          return;
        }
        if (boolVal === false) {
          if (isAstNode(node.alternate)) {
            visitNode(node.alternate, env, loopDepth);
          }
          return;
        }
      }
    }

    // Expand `for (const binding of iterable) { body }` when iterable resolves statically
    if (
      node.type === "ForOfStatement" &&
      isAstNode(node.left) &&
      isAstNode(node.right) &&
      isAstNode(node.body) &&
      loopDepth < 3
    ) {
      const items = resolveIterableItems(node.right, evalCtx, arrayHelpers, source);
      if (items && items.length > 0 && items.length <= MAX_LOOP_ITEMS) {
        let pattern: AstNode | undefined;
        if (
          node.left.type === "VariableDeclaration" &&
          Array.isArray(node.left.declarations) &&
          isAstNode(node.left.declarations[0]) &&
          isAstNode(node.left.declarations[0].id)
        ) {
          pattern = node.left.declarations[0].id;
        } else {
          pattern = node.left;
        }
        if (pattern) {
          for (const item of items) {
            const scoped = new Map(env);
            bindPatternToEnv(pattern, item, scoped);
            visitNode(node.body, scoped, loopDepth + 1);
          }
          return;
        }
      }
    }

    // Expand `Effect.forEach(iterable, (item) => ...)` and `iterable.map((item) => ...)`
    if (node.type === "CallExpression" && isAstNode(node.callee) && loopDepth < 3) {
      const rawChain = getMemberChain(node.callee);
      const args = Array.isArray(node.arguments) ? node.arguments : [];
      if (
        rawChain &&
        (rawChain === "Effect.forEach" || rawChain.endsWith(".forEach")) &&
        args.length >= 2 &&
        isAstNode(args[0]) &&
        isAstNode(args[1]) &&
        (args[1].type === "ArrowFunctionExpression" || args[1].type === "FunctionExpression")
      ) {
        const items = resolveIterableItems(args[0], evalCtx, arrayHelpers, source);
        const fnParams = Array.isArray(args[1].params) ? args[1].params : [];
        const firstParam = isAstNode(fnParams[0]) ? fnParams[0] : undefined;
        if (items && items.length > 0 && items.length <= MAX_LOOP_ITEMS && firstParam && isAstNode(args[1].body)) {
          for (const item of items) {
            const scoped = new Map(env);
            bindPatternToEnv(firstParam, item, scoped);
            visitNode(args[1].body, scoped, loopDepth + 1);
          }
          return;
        }
      }
    }

    // Bind local variable initializers inside loops (e.g., `const id = serviceLogicalId(key)`)
    if (
      loopDepth > 0 &&
      node.type === "VariableDeclarator" &&
      isAstNode(node.id) &&
      node.id.type === "Identifier" &&
      typeof node.id.name === "string" &&
      isAstNode(node.init)
    ) {
      const unwrappedInit = unwrapExpr(node.init);
      if (
        unwrappedInit &&
        unwrappedInit.type !== "YieldExpression" &&
        unwrappedInit.type !== "AwaitExpression"
      ) {
        const evaluated = extractPropertyValue(unwrappedInit, evalCtx);
        if (evaluated.kind === "literal" || evaluated.kind === "object" || evaluated.kind === "array") {
          env.set(node.id.name, evaluated);
        }
      }
    }

    // Inspect CallExpression for Stack, local resource-wrapper helper, or Catalog Resource
    if (node.type === "CallExpression" && isAstNode(node.callee)) {
      const args = Array.isArray(node.arguments) ? node.arguments : [];
      if (args.length > 0) {
        const rawChain = getMemberChain(node.callee);
        if (rawChain) {
          const helperFn = scopedResourceHelpers.get(rawChain);
          if (helperFn && isAstNode(helperFn.body) && loopDepth < 4) {
            const params = Array.isArray(helperFn.params) ? helperFn.params : [];
            const scoped = new Map(env);
            for (let i = 0; i < params.length; i++) {
              const p = params[i];
              if (isAstNode(p) && i < args.length && isAstNode(args[i])) {
                bindPatternToEnv(p, extractPropertyValue(args[i]!, evalCtx), scoped);
              }
            }
            visitNode(helperFn.body, scoped, loopDepth + 1);
            return;
          }

          const canonical = resolveCanonicalCallPath(rawChain, imports);
          const firstIdent = rawChain.split(".")[0] ?? "";
          const callSpan =
            typeof node.start === "number" && typeof node.end === "number"
              ? createSpan(filePath, source, node.start, node.end)
              : undefined;

          // Stack detection:
          // - `Alchemy.Stack(...)` or named `Stack(...)` imported from `"alchemy"`
          // - Bare `alchemy(...)` ONLY when `alchemy` was actually imported from `"alchemy"` (never local helper functions!)
          const isImportedAlchemyStack =
            canonical.toLowerCase() === "alchemy.stack" ||
            (canonical.toLowerCase() === "alchemy" &&
              imports.namespaceMap.get(firstIdent) === "alchemy");

          if (isImportedAlchemyStack) {
            const firstArg = isAstNode(args[0]) ? args[0] : undefined;
            const firstVal = firstArg ? extractPropertyValue(firstArg, evalCtx) : undefined;
            const name =
              firstVal?.kind === "literal" && typeof firstVal.value === "string"
                ? firstVal.value
                : "default";

            const secondArg = isAstNode(args[1]) ? args[1] : undefined;
            const cfg =
              secondArg?.type === "ObjectExpression"
                ? extractPropertyValue(secondArg, evalCtx).properties ?? {}
                : {};

            const stageProp = cfg.stage;
            const stage =
              stageProp?.kind === "literal" && typeof stageProp.value === "string"
                ? stageProp.value
                : undefined;

            const stateRaw = cfg.state?.raw ?? cfg.stateStore?.raw ?? "";
            let stateBackend: StackNode["stateBackend"] = "unknown";
            const namedStateImport = imports.namedImportMap.get("state");
            let usesCloudflareEncryptedState =
              /Cloudflare\.state\b|Cloudflare\.StateStore\b|CloudflareStateStore\b/i.test(stateRaw);
            if (!usesCloudflareEncryptedState && stateRaw) {
              for (const [localName, provider] of imports.namespaceMap.entries()) {
                if (provider === "cloudflare") {
                  const escaped = localName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                  if (new RegExp(`\\b${escaped}\\.(?:state|StateStore)\\s*\\(`).test(stateRaw)) {
                    usesCloudflareEncryptedState = true;
                    break;
                  }
                }
              }
            }
            if (!usesCloudflareEncryptedState && stateRaw) {
              for (const [localName, target] of imports.namedImportMap.entries()) {
                if (/^cloudflare\.(?:state|statestore)$/i.test(target)) {
                  const escaped = localName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                  if (new RegExp(`\\b${escaped}\\s*\\(`).test(stateRaw)) {
                    usesCloudflareEncryptedState = true;
                    break;
                  }
                }
              }
            }
            const usesImportedRemoteState =
              Boolean(namedStateImport && /^(gcp|aws|cloudflare)\.state$/i.test(namedStateImport)) &&
              /\bstate\s*\(/.test(stateRaw);
            const hasRemote =
              usesCloudflareEncryptedState ||
              usesImportedRemoteState ||
              /Cloudflare\.state|AWS\.state|GCP\.state|CloudflareStateStore|S3StateStore|R2StateStore|GCSStateStore|remote/i.test(
                stateRaw,
              );
            const hasLocal = /localState|FileSystemStateStore/i.test(stateRaw);
            if (hasRemote) {
              stateBackend = "remote";
            } else if (hasLocal) {
              stateBackend = "local";
            }

            const fullCallText =
              typeof node.start === "number" && typeof node.end === "number"
                ? source.slice(node.start, node.end)
                : "";
            const hasStateEncryption =
              usesCloudflareEncryptedState ||
              /StateEncryption|password\s*:/i.test(fullCallText) ||
              /StateEncryption/i.test(source);

            // Detect stack-level RemovalPolicy (e.g. `platform(settings).pipe(keptOnRemoval(settings))` or `.pipe(RemovalPolicy.retain())`)
            let defaultRemovalPolicy: StackNode["defaultRemovalPolicy"];
            if (/RemovalPolicy\.protect\s*\(/.test(fullCallText)) {
              defaultRemovalPolicy = "protect";
            } else if (/RemovalPolicy\.retain\s*\(/.test(fullCallText)) {
              defaultRemovalPolicy = "retain";
            } else {
              for (const [helperName, policy] of removalHelpers.entries()) {
                const escaped = helperName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                if (new RegExp(`\\.pipe\\s*\\([^)]*\\b${escaped}\\s*\\(`).test(fullCallText)) {
                  defaultRemovalPolicy = policy;
                  break;
                }
              }
            }

            graph.stacks.push({
              name,
              stage,
              alchemyVersion: canonical.toLowerCase() === "alchemy.stack" ? "v2" : "v1",
              stateBackend,
              hasStateEncryption,
              usesSecrets: fileUsesSecrets,
              defaultRemovalPolicy,
              source: callSpan,
            });
            // Continue walking the 3rd arg (stack body) so resources inside `Stack(..., Effect.gen(...))` are extracted!
            for (const arg of args.slice(2)) {
              visitNode(arg, env, loopDepth);
            }
            return;
          }

          const catalogEntry = lookupResourceCatalog(canonical);
          const uncoveredType = catalogEntry
            ? undefined
            : uncoveredResourceType(rawChain, canonical, imports);
          if (uncoveredType && isAstNode(args[0])) {
            const idValue = extractPropertyValue(args[0], evalCtx);
            const id =
              idValue.kind === "literal" && typeof idValue.value === "string" ? idValue.value : undefined;
            const seen = graph.uncoveredResources?.some(
              (r) =>
                r.id === id &&
                r.source?.filePath === callSpan?.filePath &&
                r.source?.startOffset === callSpan?.startOffset,
            );
            if ((id !== undefined || args[0].type === "TemplateLiteral") && !seen) {
              (graph.uncoveredResources ??= []).push({ id, type: uncoveredType, source: callSpan });
            }
          }
          if (catalogEntry) {
            const firstArg = isAstNode(args[0]) ? args[0] : undefined;
            const secondArg = isAstNode(args[1]) ? args[1] : undefined;
            const thirdArg = isAstNode(args[2]) ? args[2] : undefined;

            const firstEval = firstArg ? extractPropertyValue(firstArg, evalCtx) : undefined;
            const resourceId =
              firstEval?.kind === "literal" && typeof firstEval.value === "string"
                ? firstEval.value
                : (typeof node.start === "number" ? callToVarName.get(node.start) : undefined) ??
                  `${catalogEntry.resourceType}#${callSpan?.startLine ?? 0}`;

            if (typeof node.start === "number" && loopDepth === 0) {
              const assignedVar = callToVarName.get(node.start);
              if (assignedVar) varToResourceId.set(assignedVar, resourceId);
            }

            let properties: Record<string, PropertyValue> = {};
            let configObjectSpan: ReturnType<typeof createSpan> | undefined;

            if (secondArg?.type === "ObjectExpression") {
              const extracted = extractPropertyValue(secondArg, evalCtx);
              properties = extracted.properties ?? {};
              if (typeof secondArg.start === "number" && typeof secondArg.end === "number") {
                configObjectSpan = createSpan(filePath, source, secondArg.start, secondArg.end);
              }
            } else if (secondArg) {
              // e.g. `IAM.ServiceAccount(\`Account\${pascal(key)}\`, ACCOUNTS[key])`
              const extracted = extractPropertyValue(secondArg, evalCtx);
              if (extracted.kind === "object" && extracted.properties) {
                properties = extracted.properties;
              }
            } else if (firstArg?.type === "ObjectExpression") {
              const extracted = extractPropertyValue(firstArg, evalCtx);
              properties = extracted.properties ?? {};
              if (typeof firstArg.start === "number" && typeof firstArg.end === "number") {
                configObjectSpan = createSpan(filePath, source, firstArg.start, firstArg.end);
              }
            }

            // Detect `.pipe(RemovalPolicy.retain())`, `.pipe(RemovalPolicy.protect())`, or helper combinators (`.pipe(heldData(settings))`)
            if (typeof node.end === "number" && !properties.removalPolicy) {
              const chainedPolicy = detectChainedRemovalPolicy(
                source.slice(node.end, node.end + 240),
                removalHelpers,
              );
              if (chainedPolicy) {
                properties.removalPolicy = {
                  kind: "literal",
                  value: chainedPolicy,
                  raw: `${chainedPolicy}()`,
                };
              }
            }

            const stage =
              properties.stage?.kind === "literal" && typeof properties.stage.value === "string"
                ? properties.stage.value
                : graph.stacks[graph.stacks.length - 1]?.stage;

            const resourceNode: ResourceNode = {
              id: resourceId,
              provider: catalogEntry.provider,
              resourceType: catalogEntry.resourceType,
              rawConstructor: rawChain,
              alchemyVersion:
                imports.detectedVersion !== "unknown"
                  ? imports.detectedVersion
                  : graph.detectedVersion,
              stage,
              properties,
              configObjectSpan,
              callSpan,
              isStateful: catalogEntry.isStateful,
              isPublicEntrypoint: catalogEntry.isPublicEntrypoint,
              source: callSpan,
            };

            if (thirdArg) {
              const inspected = inspectHandlerBody(thirdArg, filePath, source, varToResourceId);
              resourceNode.handlerSignals = inspected.signals;
              for (const b of inspected.bindings) {
                graph.bindings.push({
                  fromResourceId: resourceId,
                  toResourceId: b.toResourceId,
                  grantedPrivilege: b.grantedPrivilege,
                  observedOperations: b.observedOperations,
                  hasAuthGuard: inspected.signals.hasAuthGuard,
                  bindingSymbol: b.bindingSymbol,
                  source: b.span ?? callSpan,
                });
              }
            }

            const v1Bindings = properties.bindings;
            if (v1Bindings?.kind === "object" && v1Bindings.properties) {
              for (const [bindingKey, bindingVal] of Object.entries(v1Bindings.properties)) {
                if (bindingVal.kind === "reference" && typeof bindingVal.value === "string") {
                  const targetId = varToResourceId.get(bindingVal.value) ?? bindingVal.value;
                  graph.bindings.push({
                    fromResourceId: resourceId,
                    toResourceId: targetId,
                    grantedPrivilege: "read-write",
                    bindingSymbol: bindingKey,
                    hasAuthGuard: resourceNode.handlerSignals?.hasAuthGuard,
                    source: bindingVal.span ?? callSpan,
                  });
                }
              }
            }

            graph.resources.push(resourceNode);
            // Still walk children of arguments (e.g. inline `Cloudflare.DurableObject(...)` inside `env: { ... }`)
            for (const arg of args) {
              visitNode(arg, env, loopDepth);
            }
            return;
          }
        }
      }
    }

    // Default AST recursion
    for (const [key, val] of Object.entries(node)) {
      if (key === "type" || key === "start" || key === "end") continue;
      if (Array.isArray(val)) {
        for (const item of val) {
          visitNode(item, env, loopDepth);
        }
      } else if (isAstNode(val)) {
        visitNode(val, env, loopDepth);
      }
    }
  }

  visitNode(program, baseConstEnv, 0);

  // Apply inline `// alchesec-auth: <reason>` and `// alchesec-auth ServiceApi: <reason>` annotations
  const authAnnotations = extractAuthAnnotationsFromComments(
    filePath,
    source,
    parsed.comments,
  );
  if (authAnnotations.length > 0) {
    const fileResources = graph.resources.filter(
      (r) => r.source?.filePath === filePath,
    );
    for (const ann of authAnnotations) {
      if (ann.resourceIds.length === 0) {
        for (const res of fileResources) {
          const line = res.source?.startLine;
          if (line !== undefined && (line === ann.line || line === ann.line + 1)) {
            res.handlerSignals = {
              ...res.handlerSignals,
              hasAuthGuard: true,
              authReason: ann.reason,
              authSource: "annotation",
            };
          }
        }
      } else {
        projectCtx?.namedAuthAnnotations.push(ann);
        for (const res of fileResources) {
          if (ann.resourceIds.some((pat) => matchesResourcePattern(res.id, pat))) {
            res.handlerSignals = {
              ...res.handlerSignals,
              hasAuthGuard: true,
              authReason: ann.reason,
              authSource: "annotation",
            };
          }
        }
      }
    }
  }
}

export function createEmptyGraphRaw(rootDir: string): AlchemyGraph {
  return {
    rootDir,
    detectedVersion: "unknown",
    filesScanned: [],
    fileContents: {},
    stacks: [],
    resources: [],
    bindings: [],
    stateContext: {
      alchemyDirExists: false,
      alchemyDirGitIgnored: true,
      trackedStateFiles: [],
      stateFiles: [],
      unencryptedSecrets: [],
      stateResources: [],
    },
  };
}

export function analyzeSnippetWithParser(
  code: string,
  parseFn: SourceParserFn,
  filePath = "alchemy.run.ts",
): AlchemyGraph {
  const graph = createEmptyGraphRaw(".");
  graph.filesScanned.push(filePath);
  graph.fileContents[filePath] = code;
  const projectCtx = createProjectExtractionContext();
  collectProjectContextFromFile(filePath, code, projectCtx, parseFn);
  extractFileToGraphWithParser(filePath, code, graph, parseFn, projectCtx);
  applyNamedAuthAnnotationsToGraph(graph, projectCtx.namedAuthAnnotations);
  postProcessAlchemyGraph(graph);
  return graph;
}

export { postProcessAlchemyGraph };
