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

function toPropertyValue(val: unknown): PropertyValue {
  if (val === null || val === undefined || typeof val === "string" || typeof val === "number" || typeof val === "boolean") {
    return { kind: "literal", value: val, raw: JSON.stringify(val) };
  }
  if (Array.isArray(val)) {
    return { kind: "array", items: val.map(toPropertyValue), raw: JSON.stringify(val) };
  }
  if (typeof val === "object") {
    const obj = val as Record<string, unknown>;
    if ("@secret" in obj || "_tag" in obj && obj._tag === "Redacted") {
      return { kind: "redacted", isRedacted: true };
    }
    const properties: Record<string, PropertyValue> = {};
    for (const [k, v] of Object.entries(obj)) {
      properties[k] = toPropertyValue(v);
    }
    return { kind: "object", properties, raw: JSON.stringify(val) };
  }
  return { kind: "dynamic" };
}

export interface GuardOptions {
  stage?: string;
  stackName?: string;
  stageFilter?: string[];
  presets?: Array<readonly SecurityRule[]>;
  customPolicies?: CustomPolicy[];
  failOn?: Severity;
}

export function evaluateRuntimeResources(
  resources: RuntimeResourceSpec[],
  options: GuardOptions = {},
): { passed: boolean; findings: Finding[] } {
  const stage = options.stage ?? process.env.ALCHEMY_STAGE ?? "prod";
  if (options.stageFilter && !options.stageFilter.includes(stage)) {
    return { passed: true, findings: [] };
  }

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
   * Guards an Alchemy stack / resource manifest before deployment.
   * Throws a tagged PolicyViolationError (Effect-compatible `_tag: "PolicyViolationError"`)
   * when blocking findings exceed `failOn`.
   */
  guard<T extends { resources?: RuntimeResourceSpec[] }>(
    stack: T,
    options: GuardOptions = {},
  ): T {
    const resources = stack.resources ?? [];
    const { passed, findings } = evaluateRuntimeResources(resources, options);
    if (!passed) {
      const threshold = parseSeverity(options.failOn ?? "high", "failOn");
      const blocking = findings.filter(
        (f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[threshold],
      );
      throw new PolicyViolationError(blocking, options.stage ?? "prod");
    }
    return stack;
  },

  evaluateResources: evaluateRuntimeResources,
  definePolicy,
  presets,
};
