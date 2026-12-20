import {
  createSpan,
  type AlchemyGraph,
  type AlchemyVersion,
  type PrivilegeLevel,
  type PropertyValue,
  type ResourceNode,
  type SourceParserFn,
  type StackNode,
} from "@alchesec/core/browser";
import { lookupResourceCatalog } from "./catalog.ts";


// Minimal structural AST helper type so we stay resilient across oxc-parser node variants without `any`
interface AstNode {
  type: string;
  start?: number;
  end?: number;
  [key: string]: unknown;
}

function isAstNode(value: unknown): value is AstNode {
  return (
    typeof value === "object" &&
    value !== null &&
    "type" in value &&
    typeof (value as { type: unknown }).type === "string"
  );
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
  if (node.type === "Identifier" && typeof node.name === "string") {
    return node.name;
  }
  // Unwrap TS instantiation expressions like `Cloudflare.Worker<Api>`
  if (node.type === "TSInstantiationExpression" && isAstNode(node.expression)) {
    return getMemberChain(node.expression);
  }
  // Unwrap curried zero-arg Alchemy v2 class factory calls like `Cloudflare.Worker<Api>()(...)`
  if (
    node.type === "CallExpression" &&
    isAstNode(node.callee) &&
    (!Array.isArray(node.arguments) || node.arguments.length === 0)
  ) {
    return getMemberChain(node.callee);
  }
  if (node.type === "MemberExpression") {
    const obj = isAstNode(node.object) ? getMemberChain(node.object) : undefined;
    const prop =
      !node.computed && isAstNode(node.property) && node.property.type === "Identifier"
        ? String(node.property.name)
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

interface ImportContext {
  /** local identifier -> canonical provider prefix ("alchemy" | "cloudflare" | "aws" | "gcp" | "docker" | "effect") */
  namespaceMap: Map<string, string>;
  /** local named import -> canonical resource path or symbol */
  namedImportMap: Map<string, string>;
  detectedVersion: AlchemyVersion;
}

function mapSourceToProvider(source: string): string | undefined {
  const s = source.toLowerCase();
  if (s === "alchemy") return "alchemy";
  if (s === "@alchemy.run/cloudflare" || s === "alchemy/cloudflare") return "cloudflare";
  if (s === "@alchemy.run/aws" || s === "alchemy/aws") return "aws";
  if (s === "@alchemy.run/gcp" || s === "alchemy/gcp") return "gcp";
  if (s === "@alchemy.run/docker" || s === "alchemy/docker") return "docker";
  if (s === "effect" || s.startsWith("effect/")) return "effect";
  return undefined;
}

function extractImports(program: AstNode): ImportContext {
  const namespaceMap = new Map<string, string>();
  const namedImportMap = new Map<string, string>();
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
    if (!provider) continue;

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

  return { namespaceMap, namedImportMap, detectedVersion };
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

function extractPropertyValue(
  node: AstNode,
  filePath: string,
  source: string,
  constEnv: Map<string, PropertyValue>,
): PropertyValue {
  const span =
    typeof node.start === "number" && typeof node.end === "number"
      ? createSpan(filePath, source, node.start, node.end)
      : undefined;
  const raw =
    typeof node.start === "number" && typeof node.end === "number"
      ? source.slice(node.start, node.end)
      : undefined;

  if (node.type === "Literal") {
    return { kind: "literal", value: node.value, raw, span };
  }

  if (node.type === "TemplateLiteral") {
    const quasis = Array.isArray(node.quasis) ? node.quasis : [];
    const expressions = Array.isArray(node.expressions) ? node.expressions : [];
    if (expressions.length === 0 && quasis.length === 1 && isAstNode(quasis[0])) {
      const val = isAstNode(quasis[0].value) ? quasis[0].value.cooked : undefined;
      return { kind: "literal", value: val, raw, span };
    }
    return { kind: "dynamic", raw, span };
  }

  if (node.type === "UnaryExpression" && node.operator === "!" && isAstNode(node.argument)) {
    const inner = extractPropertyValue(node.argument, filePath, source, constEnv);
    if (inner.kind === "literal" && typeof inner.value === "boolean") {
      return { kind: "literal", value: !inner.value, raw, span };
    }
  }

  if (node.type === "Identifier" && typeof node.name === "string") {
    const known = constEnv.get(node.name);
    if (known) return { ...known, span: span ?? known.span };
    return { kind: "reference", value: node.name, raw, span };
  }

  if (node.type === "MemberExpression") {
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
      return { kind: "reference", value: chain, raw, span };
    }
  }

  if (node.type === "CallExpression" && isAstNode(node.callee)) {
    const chain = getMemberChain(node.callee);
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
    }
    return { kind: "dynamic", raw, span };
  }

  if (node.type === "ObjectExpression") {
    const properties: Record<string, PropertyValue> = {};
    const props = Array.isArray(node.properties) ? node.properties : [];
    for (const prop of props) {
      if (!isAstNode(prop) || prop.type !== "Property") continue;
      const key = isAstNode(prop.key) ? getPropertyKeyName(prop.key) : undefined;
      if (!key || !isAstNode(prop.value)) continue;
      properties[key] = extractPropertyValue(prop.value, filePath, source, constEnv);
    }
    return { kind: "object", properties, raw, span };
  }

  if (node.type === "ArrayExpression") {
    const elements = Array.isArray(node.elements) ? node.elements : [];
    const items: PropertyValue[] = [];
    for (const el of elements) {
      if (isAstNode(el)) {
        items.push(extractPropertyValue(el, filePath, source, constEnv));
      }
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

  // Track local variable -> bound resourceId inside handler (e.g. const bucket = yield* Cloudflare.R2.ReadWriteBucket(Uploads))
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

  // Detect CORS & HTML & security headers & auth guard & rate limit hints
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
    // Pattern 1: const handle = yield* Cloudflare.R2.ReadWriteBucket(Uploads)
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

    // Pattern 2: Effect.provide(Cloudflare.R2.ReadWriteBucketBinding)
    if (n.type === "CallExpression" && isAstNode(n.callee)) {
      const chain = getMemberChain(n.callee);
      const args = Array.isArray(n.arguments) ? n.arguments : [];
      if (chain && /provide/i.test(chain)) {
        for (const arg of args) {
          if (!isAstNode(arg)) continue;
          const argChain = getMemberChain(arg);
          if (argChain && /Binding/i.test(argChain)) {
            const priv = classifyBindingPrivilege(argChain);
            // Upgrade any matching binding's symbol/span for precise autofixing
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

      // Pattern 3: Observed method calls on bound handles (bucket.get, bucket.put, kv.put)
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

          // Detect KV sensitive key writes without TTL: kv.put("session:...", val)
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

export function extractFileToGraphWithParser(
  filePath: string,
  source: string,
  graph: AlchemyGraph,
  parseFn: SourceParserFn,
): void {
  const parsed = parseFn(filePath, source);
  const program = parsed.program as unknown as AstNode;
  const imports = extractImports(program);

  if (imports.detectedVersion === "v2") {
    graph.detectedVersion = "v2";
  } else if (imports.detectedVersion === "v1" && graph.detectedVersion === "unknown") {
    graph.detectedVersion = "v1";
  }

  // Pass 1: Simple single-file constant propagation + variable-to-resource mapping
  const constEnv = new Map<string, PropertyValue>();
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
      if (
        n.init.type === "Literal" ||
        n.init.type === "ObjectExpression" ||
        n.init.type === "ArrayExpression" ||
        n.init.type === "MemberExpression"
      ) {
        constEnv.set(n.id.name, extractPropertyValue(n.init, filePath, source, constEnv));
      }
    }
  });

  if (/(alchemy\.secret|Config\.redacted|Redacted\.make|process\.env\.\w*(SECRET|KEY|TOKEN|PASSWORD))/i.test(source)) {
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

  // Pass 3: Extract Stacks and Resources
  walkAst(program, (n) => {
    if (n.type !== "CallExpression" || !isAstNode(n.callee)) return;
    // Skip inner zero-arg curried factory call like `Cloudflare.Worker<Api>()` — the outer call carries args
    const args = Array.isArray(n.arguments) ? n.arguments : [];
    if (args.length === 0) return;

    const rawChain = getMemberChain(n.callee);
    if (!rawChain) return;

    const canonical = resolveCanonicalCallPath(rawChain, imports);
    const callSpan =
      typeof n.start === "number" && typeof n.end === "number"
        ? createSpan(filePath, source, n.start, n.end)
        : undefined;

    // Detect Alchemy.Stack("name", { state: ..., stage: ... }, body) or v1 alchemy("name", { stage: ... })
    if (
      canonical.toLowerCase() === "alchemy.stack" ||
      canonical.toLowerCase() === "alchemy"
    ) {
      const firstArg = isAstNode(args[0]) ? args[0] : undefined;
      const name =
        firstArg?.type === "Literal" && typeof firstArg.value === "string"
          ? firstArg.value
          : "default";

      const secondArg = isAstNode(args[1]) ? args[1] : undefined;
      const cfg =
        secondArg?.type === "ObjectExpression"
          ? extractPropertyValue(secondArg, filePath, source, constEnv).properties ?? {}
          : {};

      const stageProp = cfg.stage;
      const stage =
        stageProp?.kind === "literal" && typeof stageProp.value === "string"
          ? stageProp.value
          : undefined;

      const stateRaw = cfg.state?.raw ?? cfg.stateStore?.raw ?? "";
      let stateBackend: StackNode["stateBackend"] = "unknown";
      const hasRemote = /Cloudflare\.state|AWS\.state|GCP\.state|CloudflareStateStore|S3StateStore|R2StateStore|remote/i.test(stateRaw);
      const hasLocal = /localState|FileSystemStateStore/i.test(stateRaw);
      if (hasRemote) {
        stateBackend = "remote";
      } else if (hasLocal) {
        stateBackend = "local";
      }

      const fullCallText =
        typeof n.start === "number" && typeof n.end === "number"
          ? source.slice(n.start, n.end)
          : "";
      const hasStateEncryption =
        /StateEncryption|password\s*:/i.test(fullCallText) ||
        /StateEncryption/i.test(source);

      graph.stacks.push({
        name,
        stage,
        alchemyVersion: canonical.toLowerCase() === "alchemy.stack" ? "v2" : "v1",
        stateBackend,
        hasStateEncryption,
        usesSecrets: fileUsesSecrets,
        source: callSpan,
      });
      return;
    }

    const catalogEntry = lookupResourceCatalog(canonical);
    if (!catalogEntry) return;

    const firstArg = isAstNode(args[0]) ? args[0] : undefined;
    const secondArg = isAstNode(args[1]) ? args[1] : undefined;
    const thirdArg = isAstNode(args[2]) ? args[2] : undefined;

    const resourceId =
      firstArg?.type === "Literal" && typeof firstArg.value === "string"
        ? firstArg.value
        : (typeof n.start === "number" ? callToVarName.get(n.start) : undefined) ??
          `${catalogEntry.resourceType}#${callSpan?.startLine ?? 0}`;

    if (typeof n.start === "number") {
      const assignedVar = callToVarName.get(n.start);
      if (assignedVar) varToResourceId.set(assignedVar, resourceId);
    }

    let properties: Record<string, PropertyValue> = {};
    let configObjectSpan: ReturnType<typeof createSpan> | undefined;

    if (secondArg?.type === "ObjectExpression") {
      const extracted = extractPropertyValue(secondArg, filePath, source, constEnv);
      properties = extracted.properties ?? {};
      if (typeof secondArg.start === "number" && typeof secondArg.end === "number") {
        configObjectSpan = createSpan(filePath, source, secondArg.start, secondArg.end);
      }
    } else if (firstArg?.type === "ObjectExpression") {
      const extracted = extractPropertyValue(firstArg, filePath, source, constEnv);
      properties = extracted.properties ?? {};
      if (typeof firstArg.start === "number" && typeof firstArg.end === "number") {
        configObjectSpan = createSpan(filePath, source, firstArg.start, firstArg.end);
      }
    }

    // Detect Alchemy v2 `.pipe(..., retain())` / `.pipe(Alchemy.retain())` chained onto resource constructor
    if (
      typeof n.end === "number" &&
      !properties.removalPolicy &&
      /^\s*\.pipe\s*\([^;{}]{0,200}\b(?:Alchemy\.|RemovalPolicy\.)?retain\s*\(/.test(
        source.slice(n.end, n.end + 240),
      )
    ) {
      properties.removalPolicy = {
        kind: "literal",
        value: "retain",
        raw: "retain()",
      };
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
      alchemyVersion: imports.detectedVersion !== "unknown" ? imports.detectedVersion : graph.detectedVersion,
      stage,
      properties,
      configObjectSpan,
      callSpan,
      isStateful: catalogEntry.isStateful,
      isPublicEntrypoint: catalogEntry.isPublicEntrypoint,
      source: callSpan,
    };

    // Inspect v2 Effect handler body (3rd arg)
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

    // Inspect v1 bindings object: Worker("api", { bindings: { UPLOADS: uploads } })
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
  });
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
  extractFileToGraphWithParser(filePath, code, graph, parseFn);
  return graph;
}
