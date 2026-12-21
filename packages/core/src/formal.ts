import type { AuthenticatedEntrypointConfig } from "./config-types.ts";
import type {
  AlchemyGraph,
  BindingEdge,
  CloudProvider,
  PrivilegeLevel,
  PropertyValue,
  ResourceNode,
  Severity,
} from "./ir.ts";
import { applyAuthenticatedEntrypointsToGraph } from "./portable.ts";

export type FormalModelKind = "attack-path" | "iam-escalation" | "lifecycle";
export type FormalVerifyMode = FormalModelKind | "all";

export interface FormalActionMetadata {
  actionName: string;
  kind:
    | "ingress"
    | "lateral-move"
    | "secret-exfil"
    | "deploy"
    | "rollback"
    | "idle";
  summary: string;
  fromResourceId?: string;
  toResourceId?: string;
  privilege?: PrivilegeLevel;
  filePath?: string;
  line?: number;
}

export interface FormalInvariantMetadata {
  name: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  compliance: {
    soc2?: string[];
    iso27001?: string[];
    cwe?: string[];
  };
}

export interface ModeledResourceSummary {
  id: string;
  symbol: string;
  resourceType: string;
  provider: CloudProvider;
  isStateful: boolean;
  isPublicEntrypoint: boolean;
  isDirectlyPublicStore: boolean;
  hasAuthGuard: boolean;
  hasRetention: boolean;
  hasHardcodedSecret: boolean;
  filePath?: string;
  line?: number;
}

export interface SynthesizedFormalModel {
  kind: FormalModelKind;
  title: string;
  fileName: string;
  stage: string;
  tlaTsSource: string;
  modeledResources: ModeledResourceSummary[];
  actions: Record<string, FormalActionMetadata>;
  invariants: Record<string, FormalInvariantMetadata>;
  assumptions: string[];
  truncatedResourcesCount: number;
}

export interface SynthesizeFormalOptions {
  mode?: FormalVerifyMode;
  stage?: string;
  maxResources?: number;
  /**
   * Public entrypoints that enforce authentication in application code outside
   * the IaC directory. Applied to `attack-path` (unauthenticated reachability)
   * while `iam-escalation` retains defense-in-depth post-auth compromise checks.
   */
  authenticatedEntrypoints?: AuthenticatedEntrypointConfig[];
}

const SECRET_KEY_RE =
  /(secret|password|passwd|api[_-]?key|token|private[_-]?key|access[_-]?key|auth[_-]?token|webhook[_-]?secret|jwt|signing[_-]?key|database[_-]?url|db[_-]?url)/i;

const SECRET_IDENTIFIER_KEY_RE =
  /^(?:secretId|secretName|secretRef|secretKeyRef|secretPath|secretArn)$/i;

const OIDC_CLAIM_KEY_RE =
  /(?:^|\.)(?:token\.actions\.githubusercontent\.com|accounts\.google\.com|oidc\.eks\.|cognito-identity\.amazonaws\.com)(?::[a-z_]+)?$/i;

const LITERAL_SECRET_VALUE_RE =
  /^(?:AKIA[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{16,}|gh[pous]_[A-Za-z0-9_]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|-----BEGIN .*PRIVATE KEY-----|postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@)/;

function getBool(props: Record<string, PropertyValue>, ...keys: string[]): boolean | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "boolean") {
      return p.value;
    }
  }
  return undefined;
}

function getString(props: Record<string, PropertyValue>, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "string") {
      return p.value;
    }
  }
  return undefined;
}

function hasHardcodedSecretProp(props: Record<string, PropertyValue>): boolean {
  for (const [key, val] of Object.entries(props)) {
    if (val.kind === "literal" && typeof val.value === "string") {
      const str = val.value.trim();
      if (str.length >= 8) {
        if (LITERAL_SECRET_VALUE_RE.test(str)) return true;
        if (
          !SECRET_IDENTIFIER_KEY_RE.test(key) &&
          SECRET_KEY_RE.test(key) &&
          !OIDC_CLAIM_KEY_RE.test(key) &&
          !/^(example|placeholder|changeme|test|dummy|none)$/i.test(str)
        ) {
          return true;
        }
      }
    } else if (val.kind === "object" && val.properties) {
      if (hasHardcodedSecretProp(val.properties)) return true;
    } else if (val.kind === "array" && val.items) {
      for (const item of val.items) {
        if (item.kind === "object" && item.properties && hasHardcodedSecretProp(item.properties)) {
          return true;
        }
      }
    }
  }
  return false;
}

function isDirectlyPublicStore(res: ResourceNode): boolean {
  if (getBool(res.properties, "publicAccess", "publiclyAccessible", "public", "allowPublicAccess") === true) {
    return true;
  }
  const acl = getString(res.properties, "acl", "accessControl", "predefinedAcl")?.toLowerCase();
  if (acl && (acl.includes("public-read") || acl.includes("allusers"))) {
    return true;
  }
  // Open Cloudflare Access policy (`everyone: true`)
  const include = res.properties.include;
  if (include?.kind === "array" && include.items) {
    for (const item of include.items) {
      if (item.kind === "object" && item.properties && getBool(item.properties, "everyone") === true) {
        return true;
      }
    }
  }
  return false;
}

function hasRetentionProtection(res: ResourceNode): boolean {
  const removalPolicy = getString(res.properties, "removalPolicy")?.toLowerCase();
  if (removalPolicy === "retain" || removalPolicy === "protect") {
    return true;
  }
  if (
    getBool(
      res.properties,
      "retain",
      "deletionProtection",
      "deletionProtectionEnabled",
      "deleteProtection",
      "preventDestroy",
    ) === true
  ) {
    return true;
  }
  if (getBool(res.properties, "forceDestroy") === false) {
    return true;
  }
  return false;
}

function isDeployIdentityResource(res: Pick<ResourceNode, "id" | "resourceType">): boolean {
  if (res.resourceType !== "gcp:iam:service-account" && res.resourceType !== "aws:iam:role") {
    return false;
  }
  return /(infra[-_]?deploy|github[-_]?actions[-_]?deploy|deployer|ci[-_]?deploy|admin)/i.test(res.id);
}

function isExploitablePublicCompute(res: Pick<ResourceNode, "resourceType" | "isPublicEntrypoint">): boolean {
  if (!res.isPublicEntrypoint) return false;
  // Network plumbing (IPs, forwarding rules, proxies, DNS records, CDN backend buckets) do not execute arbitrary code
  if (
    res.resourceType === "gcp:compute:global-address" ||
    res.resourceType === "gcp:compute:global-forwarding-rule" ||
    res.resourceType === "gcp:compute:target-http-proxy" ||
    res.resourceType === "gcp:compute:target-https-proxy" ||
    res.resourceType === "gcp:compute:backend-bucket" ||
    res.resourceType === "gcp:compute:backend-service" ||
    res.resourceType === "cloudflare:dns:record"
  ) {
    return false;
  }
  return true;
}

function sanitizeIdentifier(raw: string, used: Set<string>): string {
  let base = raw.replace(/[^A-Za-z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_+|_+$/g, "");
  if (!base) base = "resource";
  if (/^[0-9]/.test(base)) base = `r_${base}`;
  let candidate = base;
  let counter = 2;
  while (used.has(candidate)) {
    candidate = `${base}_${counter++}`;
  }
  used.add(candidate);
  return candidate;
}

function inferStage(graph: AlchemyGraph, overrideStage?: string): string {
  return (
    overrideStage ??
    graph.stacks[0]?.stage ??
    graph.resources.find((r) => r.stage)?.stage ??
    "prod"
  );
}

function isProdStage(stage: string): boolean {
  const s = stage.toLowerCase();
  return s === "prod" || s === "production" || s === "live";
}

function selectResources(
  graph: AlchemyGraph,
  maxResources: number,
  filter?: (r: ResourceNode) => boolean,
  options: { prioritizeUnauthenticated?: boolean } = {},
): { selected: ModeledResourceSummary[]; truncatedCount: number } {
  const boundIds = new Set<string>();
  const adminSourceIds = new Set<string>();
  const adminTargetIds = new Set<string>();
  const unauthEntrypointIds = new Set<string>();
  const directUnauthTargetIds = new Set<string>();

  for (const res of graph.resources) {
    if (isExploitablePublicCompute(res) && !res.handlerSignals?.hasAuthGuard) {
      unauthEntrypointIds.add(res.id);
    }
  }

  for (const edge of graph.bindings) {
    boundIds.add(edge.fromResourceId);
    boundIds.add(edge.toResourceId);
    if (edge.grantedPrivilege === "admin") {
      adminSourceIds.add(edge.fromResourceId);
      adminTargetIds.add(edge.toResourceId);
    }
    if (unauthEntrypointIds.has(edge.fromResourceId) && !edge.hasAuthGuard) {
      directUnauthTargetIds.add(edge.toResourceId);
    }
  }

  const candidates = filter ? graph.resources.filter(filter) : [...graph.resources];

  // Prioritize security-relevant resources so state space remains compact and focused:
  // 1. Unauthenticated public compute entrypoints bound to workloads/identities
  // 2. Identities directly bound from unauthenticated public entrypoints (so guarding some services never hides an unguarded sibling)
  // 3. Deploy/admin target identities reachable via admin edges
  // 4. Intermediate/source identities with outgoing admin/impersonation edges
  // 5. Directly public stores, stateful stores, and secret holders
  const scored = candidates.map((res) => {
    const publicStore = isDirectlyPublicStore(res);
    const hardcodedSecret =
      hasHardcodedSecretProp(res.properties) ||
      (res.stateMeta?.unencryptedSecrets?.length ?? 0) > 0;
    const exploitableCompute = isExploitablePublicCompute(res);
    const hasAuth = Boolean(res.handlerSignals?.hasAuthGuard);
    const isDeployId = isDeployIdentityResource(res);
    const isImpersonationActor =
      res.resourceType === "gcp:iam:service-account" && adminSourceIds.has(res.id);
    const computePriority = options.prioritizeUnauthenticated
      ? exploitableCompute && !hasAuth && boundIds.has(res.id)
        ? 240
        : exploitableCompute && !hasAuth
          ? 110
          : exploitableCompute && boundIds.has(res.id)
            ? 45
            : exploitableCompute
              ? 20
              : 0
      : exploitableCompute && boundIds.has(res.id)
        ? 200
        : exploitableCompute
          ? 60
          : 0;
    const unauthTargetBoost =
      options.prioritizeUnauthenticated && directUnauthTargetIds.has(res.id)
        ? 165
        : 0;
    const priority =
      computePriority +
      unauthTargetBoost +
      (isDeployId && adminTargetIds.has(res.id) ? 180 : 0) +
      (isImpersonationActor ? 150 : 0) +
      (publicStore ? 120 : 0) +
      (res.isStateful && boundIds.has(res.id) ? 90 : res.isStateful ? 40 : 0) +
      (boundIds.has(res.id) ? 30 : 0) +
      (hardcodedSecret ? 25 : 0);
    return { res, publicStore, hardcodedSecret, exploitableCompute, priority };
  });

  scored.sort((a, b) => b.priority - a.priority || a.res.id.localeCompare(b.res.id));

  const limited = scored.slice(0, maxResources);
  const truncatedCount = Math.max(0, scored.length - limited.length);
  const usedSymbols = new Set<string>(["noop", "state", "compromised", "dataTampered", "storageState"]);

  const selected: ModeledResourceSummary[] = limited.map(
    ({ res, publicStore, hardcodedSecret, exploitableCompute }) => ({
      id: res.id,
      symbol: sanitizeIdentifier(res.id, usedSymbols),
      resourceType: res.resourceType,
      provider: res.provider,
      isStateful: res.isStateful,
      isPublicEntrypoint: exploitableCompute,
      isDirectlyPublicStore: publicStore,
      hasAuthGuard: Boolean(res.handlerSignals?.hasAuthGuard),
      hasRetention: hasRetentionProtection(res),
      hasHardcodedSecret: hardcodedSecret,
      filePath: res.source?.filePath,
      line: res.source?.startLine,
    }),
  );

  return { selected, truncatedCount };
}

export function synthesizeAttackPathModel(
  graph: AlchemyGraph,
  options: {
    stage?: string;
    maxResources?: number;
    authenticatedEntrypoints?: AuthenticatedEntrypointConfig[];
  } = {},
): SynthesizedFormalModel {
  const stage = inferStage(graph, options.stage);
  const { graph: effectiveGraph, matched: authOverrides } =
    applyAuthenticatedEntrypointsToGraph(
      graph,
      options.authenticatedEntrypoints,
      stage,
    );
  const maxResources = options.maxResources ?? 12;
  const { selected, truncatedCount } = selectResources(
    effectiveGraph,
    maxResources,
    undefined,
    { prioritizeUnauthenticated: true },
  );

  const byId = new Map(selected.map((r) => [r.id, r]));
  const statefulResources = selected.filter((r) => r.isStateful);
  const secretResources = selected.filter((r) => r.hasHardcodedSecret);
  const deployIdentities = selected.filter((r) => isDeployIdentityResource(r));

  const actions: Record<string, FormalActionMetadata> = {};
  const invariants: Record<string, FormalInvariantMetadata> = {};
  const lines: string[] = [
    "// Auto-generated by alchesec — Formal Attack-Path Reachability Model (TLA-ts)",
    `// Stack stage: ${stage} | Modeled resources: ${selected.length} | Bindings: ${graph.bindings.length}`,
    "// Run directly with: npx tla alchemy-attack-path.tla.ts",
    "",
  ];

  if (selected.length === 0) {
    lines.push(
      "let boundaryVerified = true;",
      "",
      "export const verifyEmptyStack = () => {",
      "  if (boundaryVerified) return;",
      "  boundaryVerified = true;",
      "};",
      "",
      "export const noUnauthenticatedDataCompromise = () => boundaryVerified;",
      "",
    );
    actions.verifyEmptyStack = {
      actionName: "verifyEmptyStack",
      kind: "idle",
      summary: "No Alchemy resources discovered in target path",
    };
    invariants.noUnauthenticatedDataCompromise = {
      name: "noUnauthenticatedDataCompromise",
      title: "No unauthenticated path to stateful data stores",
      severity: "high",
      description: "Stateful data stores cannot be reached from unauthenticated public entrypoints.",
      remediation: "Protect public Workers/APIs with authentication guards and keep data stores private.",
      compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.8.2", "A.8.20"], cwe: ["CWE-306"] },
    };

    return {
      kind: "attack-path",
      title: "Attack-Path Reachability (Ingress -> Lateral Movement -> Data/Secrets)",
      fileName: "alchemy-attack-path.tla.ts",
      stage,
      tlaTsSource: lines.join("\n"),
      modeledResources: selected,
      actions,
      invariants,
      assumptions: [
        "No Alchemy resources were found in the scanned files.",
      ],
      truncatedResourcesCount: truncatedCount,
    };
  }

  // State declarations
  const compromisedInit = selected.map((r) => `  ${r.symbol}: false,`).join("\n");
  lines.push("let compromised = {", compromisedInit, "};", "");

  if (statefulResources.length > 0) {
    const tamperedInit = statefulResources.map((r) => `  ${r.symbol}: false,`).join("\n");
    lines.push("let dataTampered = {", tamperedInit, "};", "");
  }

  if (secretResources.length > 0) {
    lines.push("let secretExfiltrated = false;", "");
  }

  const statelessPublicOnly =
    statefulResources.length === 0 &&
    secretResources.length === 0 &&
    deployIdentities.length === 0;
  const internalTargets = selected.filter(
    (r) => !r.isPublicEntrypoint && !r.isDirectlyPublicStore,
  );
  const hasInternalLateralEdge = graph.bindings.some((e) => {
    const target = byId.get(e.toResourceId);
    return Boolean(
      target &&
        !target.isPublicEntrypoint &&
        !target.isDirectlyPublicStore &&
        !e.hasAuthGuard,
    );
  });
  const hasProtectedAssets =
    !statelessPublicOnly || (internalTargets.length > 0 && hasInternalLateralEdge);

  let actionCount = 0;

  // 1. Public ingress actions (unauthenticated entrypoints or publicly exposed stores)
  // Skip when the stack has only stateless public entrypoints and zero protected assets/internal targets.
  for (const res of hasProtectedAssets ? selected : []) {
    const unauthenticatedEntrypoint = res.isPublicEntrypoint && !res.hasAuthGuard;
    if (!unauthenticatedEntrypoint && !res.isDirectlyPublicStore) continue;

    const actionName = `exploitPublicIngress_${res.symbol}`;
    actionCount++;
    const reason = res.isDirectlyPublicStore
      ? `Direct public access enabled on ${res.resourceType} "${res.id}"`
      : `Unauthenticated public entrypoint ${res.resourceType} "${res.id}" has no detected auth guard`;

    actions[actionName] = {
      actionName,
      kind: "ingress",
      summary: reason,
      toResourceId: res.id,
      filePath: res.filePath,
      line: res.line,
    };

    lines.push(`// ${reason}`);
    lines.push(`export const ${actionName} = () => {`);
    lines.push(`  if (compromised.${res.symbol}) return;`);
    lines.push(`  compromised.${res.symbol} = true;`);
    if (res.isStateful && res.isDirectlyPublicStore) {
      lines.push(`  dataTampered.${res.symbol} = true;`);
    }
    lines.push("};", "");
  }

  // 2. Lateral movement across binding edges
  const seenEdges = new Set<string>();
  for (const edge of graph.bindings) {
    const from = byId.get(edge.fromResourceId);
    const to = byId.get(edge.toResourceId);
    if (!from || !to || from.symbol === to.symbol) continue;
    if (edge.hasAuthGuard) continue;

    const edgeKey = `${from.symbol}->${to.symbol}`;
    if (seenEdges.has(edgeKey)) continue;
    seenEdges.add(edgeKey);

    const actionName = `lateralMove_${from.symbol}_to_${to.symbol}`;
    actionCount++;
    const canWrite =
      edge.grantedPrivilege === "write" ||
      edge.grantedPrivilege === "read-write" ||
      edge.grantedPrivilege === "admin";

    actions[actionName] = {
      actionName,
      kind: "lateral-move",
      summary: `Lateral movement from "${from.id}" to "${to.id}" via ${edge.grantedPrivilege} binding${edge.bindingSymbol ? ` (${edge.bindingSymbol})` : ""}`,
      fromResourceId: from.id,
      toResourceId: to.id,
      privilege: edge.grantedPrivilege,
      filePath: edge.source?.filePath ?? from.filePath,
      line: edge.source?.startLine ?? from.line,
    };

    lines.push(`// Binding edge: ${from.id} --[${edge.grantedPrivilege}]--> ${to.id}`);
    lines.push(`export const ${actionName} = () => {`);
    lines.push(`  if (!compromised.${from.symbol} || compromised.${to.symbol}) return;`);
    lines.push(`  compromised.${to.symbol} = true;`);
    if (to.isStateful && canWrite) {
      lines.push(`  dataTampered.${to.symbol} = true;`);
    }
    lines.push("};", "");
  }

  // 3. Hardcoded / plaintext secret exfiltration from compromised resource
  for (const res of secretResources) {
    const actionName = `exfiltrateSecret_${res.symbol}`;
    actionCount++;
    actions[actionName] = {
      actionName,
      kind: "secret-exfil",
      summary: `Exfiltrate hardcoded/unencrypted secret from compromised resource "${res.id}"`,
      fromResourceId: res.id,
      filePath: res.filePath,
      line: res.line,
    };

    lines.push(`// Hardcoded or unencrypted secret present on "${res.id}"`);
    lines.push(`export const ${actionName} = () => {`);
    lines.push(`  if (!compromised.${res.symbol} || secretExfiltrated) return;`);
    lines.push("  secretExfiltrated = true;");
    lines.push("};", "");
  }

  // Ensure at least one well-formed action exists when a stack is fully hardened
  if (actionCount === 0) {
    const first = selected[0]!;
    lines.push(
      "// All public entrypoints and bindings are guarded — no attacker transition is enabled.",
      "export const hardenedBoundaryNoop = () => {",
      `  if (!compromised.${first.symbol}) return;`,
      `  compromised.${first.symbol} = true;`,
      "};",
      "",
    );
    actions.hardenedBoundaryNoop = {
      actionName: "hardenedBoundaryNoop",
      kind: "idle",
      summary: "All modeled boundaries are guarded (no reachable exploit transition)",
    };
  }

  // Invariants
  if (statefulResources.length > 0) {
    const noDataExpr = statefulResources.map((r) => `!compromised.${r.symbol}`).join(" && ");
    lines.push(`export const noUnauthenticatedDataCompromise = () => ${noDataExpr};`);
    invariants.noUnauthenticatedDataCompromise = {
      name: "noUnauthenticatedDataCompromise",
      title: "No unauthenticated attack path reaches stateful data stores",
      severity: "high",
      description:
        "Exhaustively checks whether an unauthenticated external actor can reach any stateful bucket, database, or KV store directly or via multi-hop bindings.",
      remediation:
        "Add authentication/authorization guards (Cloudflare Access, GCP IAP, JWT/session verification) on public Workers/Cloud Run services, disable publicAccess on data stores, and narrow IAM/Effect bindings to least privilege. If auth is enforced in application code outside this IaC directory, declare it via `authenticatedEntrypoints` in alchesec.config.ts or `// alchesec-auth <ResourceId>: <reason>`.",
      compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.8.2", "A.8.20"], cwe: ["CWE-306", "CWE-284"] },
    };

    const noTamperExpr = statefulResources.map((r) => `!dataTampered.${r.symbol}`).join(" && ");
    lines.push(`export const noUnauthenticatedDataTampering = () => ${noTamperExpr};`);
    invariants.noUnauthenticatedDataTampering = {
      name: "noUnauthenticatedDataTampering",
      title: "No unauthenticated write/admin tampering of stateful data",
      severity: "critical",
      description:
        "Checks whether an unauthenticated actor can reach a write, read-write, or admin binding to tamper with stateful data.",
      remediation:
        "Replace ReadWrite/Admin bindings with ReadOnly equivalents where writes are unneeded, and enforce authentication before write paths.",
      compliance: { soc2: ["CC6.3"], iso27001: ["A.8.2"], cwe: ["CWE-250", "CWE-732"] },
    };
  }

  if (deployIdentities.length > 0) {
    const noTakeoverExpr = deployIdentities.map((r) => `!compromised.${r.symbol}`).join(" && ");
    lines.push(`export const noDeployIdentityTakeover = () => ${noTakeoverExpr};`);
    invariants.noDeployIdentityTakeover = {
      name: "noDeployIdentityTakeover",
      title: "No multi-hop attack path reaches a CI/deploy privileged identity",
      severity: "critical",
      description:
        "Exhaustively checks whether a compromised public workload or runtime service account can pivot across IAM impersonation or project-wide serviceAccountAdmin grants to compromise a privileged deploy identity.",
      remediation:
        "Isolate provisioning/impersonation service accounts in a separate project and remove project-wide `roles/iam.serviceAccountAdmin` / `tokenCreator` / `workloadIdentityUser` from runtime identities.",
      compliance: { soc2: ["CC6.3", "CC6.1"], iso27001: ["A.8.2", "A.5.15"], cwe: ["CWE-269"] },
    };
  }

  if (secretResources.length > 0) {
    lines.push("export const noSecretExfiltration = () => !secretExfiltrated;");
    invariants.noSecretExfiltration = {
      name: "noSecretExfiltration",
      title: "No hardcoded/unencrypted secret reachable from public ingress",
      severity: "critical",
      description:
        "Checks whether a compromised public entrypoint can expose hardcoded or unencrypted secrets.",
      remediation:
        'Wrap all secrets with Config.redacted("VAR_NAME") (Alchemy v2) or alchemy.secret(process.env.VAR_NAME) (Alchemy v1), and enforce auth guards on public entrypoints.',
      compliance: { soc2: ["CC6.1"], iso27001: ["A.8.24"], cwe: ["CWE-798"] },
    };
  }

  if (Object.keys(invariants).length === 0) {
    if (internalTargets.length > 0 && hasInternalLateralEdge) {
      const noInternalExpr = internalTargets.map((r) => `!compromised.${r.symbol}`).join(" && ");
      lines.push(`export const noUnauthenticatedInternalCompromise = () => ${noInternalExpr};`);
      invariants.noUnauthenticatedInternalCompromise = {
        name: "noUnauthenticatedInternalCompromise",
        title: "No unauthenticated attack path reaches internal bound services",
        severity: "medium",
        description:
          "Checks whether an unauthenticated public entrypoint can pivot across bindings to internal services.",
        remediation:
          "Guard public entrypoints with authentication middleware or Cloudflare Access before invoking internal bindings.",
        compliance: { soc2: ["CC6.1", "CC6.6"], iso27001: ["A.8.20"], cwe: ["CWE-306"] },
      };
    } else {
      lines.push("export const noProtectedAssetExposure = () => true;");
      invariants.noProtectedAssetExposure = {
        name: "noProtectedAssetExposure",
        title: "No stateful data stores or secrets exposed to unauthenticated ingress",
        severity: "info",
        description:
          "Stack contains only stateless public entrypoints (e.g. static sites or DNS) with no stateful stores or hardcoded secrets.",
        remediation:
          "No action required unless this Worker handles privileged internal operations.",
        compliance: { soc2: ["CC6.1"], iso27001: ["A.8.20"] },
      };
    }
  }

  lines.push("");

  return {
    kind: "attack-path",
    title: "Attack-Path Reachability (Ingress -> Lateral Movement -> Data/Secrets)",
    fileName: "alchemy-attack-path.tla.ts",
    stage,
    tlaTsSource: lines.join("\n"),
    modeledResources: selected,
    actions,
    invariants,
    assumptions: [
      "Models static Alchemy AST resources, explicit Effect/v1 bindings, publicAccess flags, and detected auth guards.",
      "Does not model runtime business logic, network firewall rules configured outside Alchemy, or custom auth helpers not matched by handler signals.",
      ...(authOverrides.length > 0
        ? authOverrides.map(
            (o) =>
              `Authenticated entrypoint (${o.source}): ${o.resourceId} — ${o.reason}`,
          )
        : []),
      ...(statelessPublicOnly
        ? ["Stack has no stateful data stores or hardcoded secrets; stateless public entrypoints (e.g. static websites) are treated as intentionally public unless bound to unguarded internal services."]
        : []),
      ...(truncatedCount > 0
        ? [`Bounded to the top ${maxResources} security-relevant resources (${truncatedCount} lower-priority resources omitted to keep state-space exploration fast).`]
        : []),
    ],
    truncatedResourcesCount: truncatedCount,
  };
}

export function synthesizeLifecycleModel(
  graph: AlchemyGraph,
  options: { stage?: string; maxResources?: number } = {},
): SynthesizedFormalModel {
  const stage = inferStage(graph, options.stage);
  const prod = isProdStage(stage);
  const maxResources = options.maxResources ?? 10;
  const { selected, truncatedCount } = selectResources(
    graph,
    maxResources,
    (r) => r.isStateful,
  );

  const hasExplicitLocalState = graph.stacks.some((s) => s.stateBackend === "local");
  const hasRemoteState = graph.stacks.some((s) => s.stateBackend === "remote");
  const localStateCorruptionRisk = prod && hasExplicitLocalState && !hasRemoteState;

  const actions: Record<string, FormalActionMetadata> = {};
  const invariants: Record<string, FormalInvariantMetadata> = {};
  const lines: string[] = [
    "// Auto-generated by alchesec — Formal Deployment, Rollback & State-Lock Safety Model (TLA-ts)",
    `// Stack stage: ${stage} (${prod ? "production" : "non-production"}) | State backend: ${hasRemoteState ? "remote" : hasExplicitLocalState ? "local" : "unspecified"} | Stateful resources: ${selected.length}`,
    "// Run directly with: npx tla alchemy-lifecycle.tla.ts",
    "",
    "let deployInFlight = 0;",
    "let stateCorrupted = false;",
  ];

  if (selected.length > 0) {
    const storageInit = selected.map((r) => `  ${r.symbol}: "active",`).join("\n");
    lines.push(
      "",
      `let storageState: { ${selected.map((r) => `${r.symbol}: "active" | "retained" | "destroyed"`).join("; ")} } = {`,
      storageInit,
      "};",
    );
  }

  lines.push("");

  // Concurrent CI deployment actions
  lines.push(
    `// Models concurrent CI pipelines deploying stage "${stage}" (${localStateCorruptionRisk ? "NO remote state lock detected" : "state lock safe or non-prod"})`,
    "export const startConcurrentDeploy = () => {",
    "  if (deployInFlight >= 2) return;",
    "  deployInFlight += 1;",
    ...(localStateCorruptionRisk
      ? [
          "  if (deployInFlight > 1) {",
          "    stateCorrupted = true;",
          "  }",
        ]
      : []),
    "};",
    "",
    "export const finishDeploy = () => {",
    "  if (deployInFlight <= 0) return;",
    "  deployInFlight -= 1;",
    "};",
    "",
  );

  const stackSource = graph.stacks[0]?.source;
  actions.startConcurrentDeploy = {
    actionName: "startConcurrentDeploy",
    kind: "deploy",
    summary: localStateCorruptionRisk
      ? `Concurrent CI deploy started against un-locked local state backend in "${stage}"`
      : `Deploy started in stage "${stage}"`,
    filePath: stackSource?.filePath,
    line: stackSource?.startLine,
  };
  actions.finishDeploy = {
    actionName: "finishDeploy",
    kind: "deploy",
    summary: `Deploy completed in stage "${stage}"`,
    filePath: stackSource?.filePath,
    line: stackSource?.startLine,
  };

  // Rollback / destroy transitions per stateful resource
  for (const res of selected) {
    const actionName = `rollbackOrDestroy_${res.symbol}`;
    const protectedByRetention = res.hasRetention || !prod;
    actions[actionName] = {
      actionName,
      kind: "rollback",
      summary: protectedByRetention
        ? `Rollback/destroy of stateful ${res.resourceType} "${res.id}" safely retains data`
        : `Rollback/destroy of stateful ${res.resourceType} "${res.id}" permanently destroys data (no retain/deletionProtection in "${stage}")`,
      toResourceId: res.id,
      filePath: res.filePath,
      line: res.line,
    };

    lines.push(
      `// Stateful ${res.resourceType} "${res.id}" (retention=${res.hasRetention ? "enabled" : "missing"}, stage=${stage})`,
      `export const ${actionName} = () => {`,
      `  if (storageState.${res.symbol} !== "active") return;`,
      `  storageState.${res.symbol} = "${protectedByRetention ? "retained" : "destroyed"}";`,
      "};",
      "",
    );
  }

  // Invariants
  lines.push("export const noConcurrentStateCorruption = () => !stateCorrupted;");
  invariants.noConcurrentStateCorruption = {
    name: "noConcurrentStateCorruption",
    title: "No state corruption under concurrent production deploys",
    severity: "high",
    description:
      "Exhaustively checks whether two overlapping CI deployments can corrupt an un-locked local Alchemy state backend in production.",
    remediation:
      "Configure a remote, encrypted state backend with locking (e.g. CloudflareStateStore, S3StateStore, or GCSStateStore) instead of localState() in production.",
    compliance: { soc2: ["CC8.1", "A1.2"], iso27001: ["A.8.32"], cwe: ["CWE-362"] },
  };

  if (selected.length > 0) {
    const noLossExpr = selected.map((r) => `storageState.${r.symbol} !== "destroyed"`).join(" && ");
    lines.push(`export const noStatefulDataLoss = () => ${noLossExpr};`);
    invariants.noStatefulDataLoss = {
      name: "noStatefulDataLoss",
      title: "No irreversible stateful data loss during rollback or destroy",
      severity: "high",
      description:
        "Exhaustively checks whether a stack rollback, refactor, or destroy operation can permanently delete a production stateful store (DB, bucket, KV).",
      remediation:
        "Protect production stateful resources with `.pipe(retain())` (Alchemy v2), `retain: true`, or `deletionProtection: true`.",
      compliance: { soc2: ["A1.2", "CC8.1"], iso27001: ["A.8.13"], cwe: ["CWE-404"] },
    };
  }

  lines.push("");

  return {
    kind: "lifecycle",
    title: "Deployment, Rollback & State-Lock Safety",
    fileName: "alchemy-lifecycle.tla.ts",
    stage,
    tlaTsSource: lines.join("\n"),
    modeledResources: selected,
    actions,
    invariants,
    assumptions: [
      `Models up to 2 concurrent deployments (deployInFlight in 0..2) and rollback/destroy transitions for stage "${stage}".`,
      "Treats Alchemy remote state backends (CloudflareStateStore / S3StateStore / GCSStateStore) as providing optimistic/lock-safe concurrency and localState() as un-locked.",
      "Recognizes `retain: true`, `.pipe(retain())`, `deletionProtection: true`, `preventDestroy: true`, and `forceDestroy: false` as retention guards.",
      ...(truncatedCount > 0
        ? [`Bounded to ${maxResources} stateful resources (${truncatedCount} additional stateful resources omitted).`]
        : []),
    ],
    truncatedResourcesCount: truncatedCount,
  };
}

export function synthesizeIamEscalationModel(
  graph: AlchemyGraph,
  options: {
    stage?: string;
    maxResources?: number;
    authenticatedEntrypoints?: AuthenticatedEntrypointConfig[];
  } = {},
): SynthesizedFormalModel | undefined {
  const stage = inferStage(graph, options.stage);
  const { graph: effectiveGraph, matched: authOverrides } =
    applyAuthenticatedEntrypointsToGraph(
      graph,
      options.authenticatedEntrypoints,
      stage,
    );
  const deployNodes = effectiveGraph.resources.filter((r) => isDeployIdentityResource(r));
  if (deployNodes.length === 0) return undefined;

  const maxResources = options.maxResources ?? 12;
  const { selected, truncatedCount } = selectResources(
    effectiveGraph,
    maxResources,
    (r) =>
      r.resourceType === "gcp:iam:service-account" ||
      r.resourceType === "aws:iam:role" ||
      isExploitablePublicCompute(r),
  );

  const byId = new Map(selected.map((r) => [r.id, r]));
  const deployIdentities = selected.filter((r) => isDeployIdentityResource(r));
  if (deployIdentities.length === 0) return undefined;

  const actions: Record<string, FormalActionMetadata> = {};
  const invariants: Record<string, FormalInvariantMetadata> = {};
  const lines: string[] = [
    "// Auto-generated by alchesec — Formal IAM Privilege Escalation & Deploy-Identity Takeover Model (TLA-ts)",
    `// Stack stage: ${stage} | Modeled identities/workloads: ${selected.length}`,
    "// Run directly with: npx tla alchemy-iam-escalation.tla.ts",
    "",
  ];

  const compromisedInit = selected.map((r) => `  ${r.symbol}: false,`).join("\n");
  lines.push("let compromised = {", compromisedInit, "};", "");

  let actionCount = 0;

  for (const res of selected) {
    if (!res.isPublicEntrypoint) continue;
    const actionName = res.hasAuthGuard
      ? `compromiseAuthenticatedWorkload_${res.symbol}`
      : `exploitPublicIngress_${res.symbol}`;
    actionCount++;
    const summary = res.hasAuthGuard
      ? `Defense-in-depth post-auth workload compromise on authenticated ${res.resourceType} "${res.id}"`
      : `Unauthenticated public entrypoint ${res.resourceType} "${res.id}" has no detected auth guard`;
    actions[actionName] = {
      actionName,
      kind: "ingress",
      summary,
      toResourceId: res.id,
      filePath: res.filePath,
      line: res.line,
    };
    lines.push(
      `// ${summary}`,
      `export const ${actionName} = () => {`,
      `  if (compromised.${res.symbol}) return;`,
      `  compromised.${res.symbol} = true;`,
      "};",
      "",
    );
  }

  const seenEdges = new Set<string>();
  for (const edge of effectiveGraph.bindings) {
    const from = byId.get(edge.fromResourceId);
    const to = byId.get(edge.toResourceId);
    if (!from || !to || from.symbol === to.symbol) continue;
    if (edge.hasAuthGuard) continue;

    const edgeKey = `${from.symbol}->${to.symbol}`;
    if (seenEdges.has(edgeKey)) continue;
    seenEdges.add(edgeKey);

    const actionName = `lateralMove_${from.symbol}_to_${to.symbol}`;
    actionCount++;
    actions[actionName] = {
      actionName,
      kind: "lateral-move",
      summary: `Identity pivot from "${from.id}" to "${to.id}" via ${edge.grantedPrivilege} binding${edge.bindingSymbol ? ` (${edge.bindingSymbol})` : ""}`,
      fromResourceId: from.id,
      toResourceId: to.id,
      privilege: edge.grantedPrivilege,
      filePath: edge.source?.filePath ?? from.filePath,
      line: edge.source?.startLine ?? from.line,
    };
    lines.push(
      `// IAM edge: ${from.id} --[${edge.bindingSymbol ?? edge.grantedPrivilege}]--> ${to.id}`,
      `export const ${actionName} = () => {`,
      `  if (!compromised.${from.symbol} || compromised.${to.symbol}) return;`,
      `  compromised.${to.symbol} = true;`,
      "};",
      "",
    );
  }

  if (actionCount === 0) {
    const first = selected[0]!;
    lines.push(
      "export const hardenedIdentityBoundaryNoop = () => {",
      `  if (!compromised.${first.symbol}) return;`,
      `  compromised.${first.symbol} = true;`,
      "};",
      "",
    );
    actions.hardenedIdentityBoundaryNoop = {
      actionName: "hardenedIdentityBoundaryNoop",
      kind: "idle",
      summary: "No unguarded ingress-to-identity pivot exists",
    };
  }

  const noTakeoverExpr = deployIdentities.map((r) => `!compromised.${r.symbol}`).join(" && ");
  lines.push(`export const noDeployIdentityTakeover = () => ${noTakeoverExpr};`, "");
  invariants.noDeployIdentityTakeover = {
    name: "noDeployIdentityTakeover",
    title: "No multi-hop attack path reaches a CI/deploy privileged identity",
    severity: "critical",
    description:
      "Exhaustively checks whether a compromised public workload or runtime service account can pivot across IAM impersonation or project-wide serviceAccountAdmin grants to compromise a privileged deploy identity.",
    remediation:
      "Isolate provisioning/impersonation service accounts in a separate GCP project and remove project-wide `roles/iam.serviceAccountAdmin` / `tokenCreator` / `workloadIdentityUser` from runtime identities.",
    compliance: { soc2: ["CC6.3", "CC6.1"], iso27001: ["A.8.2", "A.5.15"], cwe: ["CWE-269"] },
  };

  return {
    kind: "iam-escalation",
    title: "IAM Privilege Escalation (Workload -> Runtime SA -> Deploy Identity)",
    fileName: "alchemy-iam-escalation.tla.ts",
    stage,
    tlaTsSource: lines.join("\n"),
    modeledResources: selected,
    actions,
    invariants,
    assumptions: [
      "Models public compute entrypoints, runtime Service Accounts, IAM impersonation edges, and project-wide serviceAccountAdmin grants.",
      "Defense-in-depth: assumes even authenticated public workloads may suffer post-auth compromise, so runtime SAs must never escalate to CI/deploy identities.",
      ...(authOverrides.length > 0
        ? authOverrides.map(
            (o) =>
              `Authenticated entrypoint (${o.source}): ${o.resourceId} — ${o.reason} (still checked for post-auth IAM escalation)`,
          )
        : []),
      ...(truncatedCount > 0
        ? [`Bounded to the top ${maxResources} identity/compute nodes (${truncatedCount} lower-priority nodes omitted).`]
        : []),
    ],
    truncatedResourcesCount: truncatedCount,
  };
}

export function synthesizeFormalModels(
  graph: AlchemyGraph,
  options: SynthesizeFormalOptions = {},
): SynthesizedFormalModel[] {
  const mode = options.mode ?? "all";
  const models: SynthesizedFormalModel[] = [];
  if (mode === "all" || mode === "attack-path") {
    models.push(synthesizeAttackPathModel(graph, options));
  }
  if (mode === "all" || mode === "iam-escalation") {
    const iamModel = synthesizeIamEscalationModel(graph, options);
    if (iamModel) models.push(iamModel);
  }
  if (mode === "all" || mode === "lifecycle") {
    models.push(synthesizeLifecycleModel(graph, options));
  }
  return models;
}
