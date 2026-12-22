import { lookupResourceCatalog } from "@alchesec/analyzer-ast/catalog";
import { classifyResourceType } from "@alchesec/analyzer-state/resource-type";
import {
  evaluateRules,
  parseSeverity,
  ruleDocsUrl,
  SEVERITY_ORDER,
  type AlchemyGraph,
  type CloudProvider,
  type Finding,
  type PropertyValue,
  type ResourceNode,
  type SecurityRule,
  type Severity,
} from "@alchesec/core";
import {
  ALCHEMY_CORE_RULES,
  ALL_RULES,
  AWS_RULES,
  CLOUDFLARE_RULES,
  GCP_RULES,
} from "@alchesec/rules";

export interface RuntimeResourceSpec {
  id: string;
  provider: CloudProvider;
  resourceType: string;
  isStateful?: boolean;
  isPublicEntrypoint?: boolean;
  properties: Record<string, unknown>;
}

export interface PolicyContext {
  stage: string;
  stackName?: string;
}

export interface CustomPolicy {
  id: string;
  title: string;
  severity: Severity;
  provider?: CloudProvider;
  remediation?: string;
  check: (
    resource: RuntimeResourceSpec,
    ctx: PolicyContext,
  ) => { message: string; remediation?: string } | undefined;
}

export function definePolicy(policy: CustomPolicy): CustomPolicy {
  return policy;
}

export const presets = {
  all: ALL_RULES,
  alchemy: ALCHEMY_CORE_RULES,
  cloudflare: [...ALCHEMY_CORE_RULES, ...CLOUDFLARE_RULES],
  aws: [...ALCHEMY_CORE_RULES, ...AWS_RULES],
  gcp: [...ALCHEMY_CORE_RULES, ...GCP_RULES],
  soc2: ALL_RULES.filter((r) => (r.compliance.soc2?.length ?? 0) > 0),
  iso27001: ALL_RULES.filter((r) => (r.compliance.iso27001?.length ?? 0) > 0),
} as const;

export class PolicyViolationError extends Error {
  readonly _tag = "PolicyViolationError" as const;
  readonly findings: Finding[];
  readonly stage: string;

  constructor(findings: Finding[], stage: string) {
    const summary = findings
      .map((f) => `[${f.severity.toUpperCase()}] ${f.ruleId} (${f.resourceId ?? "stack"}): ${f.message}`)
      .join("\n");
    super(
      `Alchesec blocked deployment in stage "${stage}" due to ${findings.length} policy violation(s):\n${summary}`,
    );
    this.name = "PolicyViolationError";
    this.findings = findings;
    this.stage = stage;
  }
}

/** The parts of a resolved Alchemy v2 resource that policies need. */
export interface AlchemyResource {
  Type: string;
  LogicalId: string;
  Props?: object;
  RemovalPolicy?: string;
}

export type GuardResource = RuntimeResourceSpec | AlchemyResource;

/** An Alchemy v2 stack (`yield* Stack`), or a manifest listing resources. */
export interface GuardStack {
  name?: string;
  stage?: string;
  resources: readonly GuardResource[] | Readonly<Record<string, GuardResource>>;
}

// Alchemy resources are proxies on which every unknown property reads as an Output,
// so only own keys say what an object is.
const isAlchemyResource = (val: object): val is AlchemyResource =>
  Object.hasOwn(val, "Type") && Object.hasOwn(val, "LogicalId");

function toResourceSpec(resource: GuardResource): RuntimeResourceSpec {
  if (!isAlchemyResource(resource)) return resource;
  const { Type, LogicalId, Props, RemovalPolicy } = resource;
  const { provider, isStateful } = classifyResourceType(Type);
  const known = lookupResourceCatalog(Type);
  const kept = RemovalPolicy === "retain" || RemovalPolicy === "protect";
  return {
    id: LogicalId,
    provider,
    resourceType: known?.resourceType ?? Type.toLowerCase().replaceAll(".", ":"),
    isStateful: known?.isStateful ?? isStateful,
    isPublicEntrypoint: known?.isPublicEntrypoint ?? false,
    properties: { ...Props, ...(kept ? { removalPolicy: RemovalPolicy } : {}) },
  };
}

function toPropertyValue(val: unknown, ancestors: readonly object[] = []): PropertyValue {
  if (val === null || val === undefined || typeof val === "string" || typeof val === "number" || typeof val === "boolean") {
    return { kind: "literal", value: val, raw: JSON.stringify(val) };
  }
  // Functions include Alchemy Outputs, which are unknown until deployment.
  if (typeof val !== "object" || ancestors.includes(val)) return { kind: "dynamic" };
  if (isAlchemyResource(val)) {
    return { kind: "reference", value: val.LogicalId, raw: val.LogicalId };
  }
  if ("~effect/Redacted" in val || "@secret" in val || ("_tag" in val && val._tag === "Redacted")) {
    return { kind: "redacted", isRedacted: true };
  }
  const path = [...ancestors, val];
  if (Array.isArray(val)) {
    const items = val.map((item) => toPropertyValue(item, path));
    return { kind: "array", items, raw: `[${items.map(rawOf).join(",")}]` };
  }
  const properties: Record<string, PropertyValue> = {};
  for (const [k, v] of Object.entries(val)) {
    properties[k] = toPropertyValue(v, path);
  }
  const raw = Object.entries(properties).map(([k, v]) => `${JSON.stringify(k)}:${rawOf(v)}`);
  return { kind: "object", properties, raw: `{${raw.join(",")}}` };
}

const rawOf = (prop: PropertyValue): string => prop.raw ?? `"<${prop.kind}>"`;

export interface GuardOptions {
  stage?: string;
  stackName?: string;
  stageFilter?: string[];
  presets?: Array<readonly SecurityRule[]>;
  customPolicies?: CustomPolicy[];
  failOn?: Severity;
}

export function evaluateRuntimeResources(
  inputs: readonly GuardResource[],
  options: GuardOptions = {},
): { passed: boolean; findings: Finding[] } {
  const stage = options.stage ?? process.env.ALCHEMY_STAGE ?? "prod";
  if (options.stageFilter && !options.stageFilter.includes(stage)) {
    return { passed: true, findings: [] };
  }

  const resources = inputs.map(toResourceSpec);
  const ruleMap = new Map<string, SecurityRule>();
  const selectedPresets = options.presets ?? [presets.all];
  for (const pack of selectedPresets) {
    for (const rule of pack) ruleMap.set(rule.id, rule);
  }

  const irResources: ResourceNode[] = resources.map((r) => {
    const properties: Record<string, PropertyValue> = {};
    for (const [k, v] of Object.entries(r.properties)) {
      properties[k] = toPropertyValue(v);
    }
    return {
      id: r.id,
      provider: r.provider,
      resourceType: r.resourceType,
      rawConstructor: r.resourceType,
      alchemyVersion: "v2",
      stage,
      properties,
      isStateful:
        r.isStateful ??
        /(bucket|database|d1|r2|kv|s3|dynamodb|rds|firestore|sql|storage|queue)/i.test(
          r.resourceType,
        ),
      isPublicEntrypoint:
        r.isPublicEntrypoint ??
        /(worker|lambda:function|gcp:function|cloudrun|dns:record)/i.test(r.resourceType),
    };
  });

  const graph: AlchemyGraph = {
    rootDir: process.cwd(),
    detectedVersion: "v2",
    filesScanned: [],
    fileContents: {},
    stacks: [
      {
        name: options.stackName ?? "runtime-stack",
        stage,
        alchemyVersion: "v2",
        stateBackend: "unknown",
        hasStateEncryption: true,
        usesSecrets: false,
      },
    ],
    resources: irResources,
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

  const result = evaluateRules(graph, [...ruleMap.values()], {
    stage,
    failOn: options.failOn ?? "high",
  });

  const allFindings: Finding[] = [...result.activeFindings];

  const ctx: PolicyContext = { stage, stackName: options.stackName };
  for (const policy of options.customPolicies ?? []) {
    for (const res of resources) {
      const violation = policy.check(res, ctx);
      if (!violation) continue;
      allFindings.push({
        ruleId: policy.id,
        title: policy.title,
        severity: policy.severity,
        provider: policy.provider ?? res.provider,
        resourceId: res.id,
        message: violation.message,
        remediation: violation.remediation ?? policy.remediation ?? "Resolve the organization policy violation.",
        docsUrl: ruleDocsUrl(policy.id),
        compliance: {},
      });
    }
  }

  const threshold = parseSeverity(options.failOn ?? "high", "failOn");
  const blocking = allFindings.filter(
    (f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[threshold],
  );

  return { passed: blocking.length === 0, findings: allFindings };
}

export const Alchesec = {
  /**
   * Guards an Alchemy v2 stack (`yield* Stack`) or resource manifest before deployment.
   * Throws a tagged PolicyViolationError (Effect-compatible `_tag: "PolicyViolationError"`)
   * when blocking findings exceed `failOn`. `stage` defaults to the stack's own stage.
   */
  guard<T extends GuardStack>(stack: T, options: GuardOptions = {}): T {
    const { resources } = stack;
    if (resources === null || typeof resources !== "object") {
      throw new TypeError(
        "Alchesec.guard needs a resolved stack with `resources`. Call it inside the stack's Effect, with `yield* Stack` from \"alchemy/Stack\".",
      );
    }
    const stage = options.stage ?? stack.stage ?? process.env.ALCHEMY_STAGE ?? "prod";
    const { passed, findings } = evaluateRuntimeResources(Object.values(resources), {
      ...options,
      stage,
      stackName: options.stackName ?? stack.name,
    });
    if (!passed) {
      const threshold = parseSeverity(options.failOn ?? "high", "failOn");
      const blocking = findings.filter(
        (f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[threshold],
      );
      throw new PolicyViolationError(blocking, stage);
    }
    return stack;
  },

  evaluateResources: evaluateRuntimeResources,
  definePolicy,
  presets,
};
