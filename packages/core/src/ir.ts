export type AlchemyVersion = "v2" | "v1" | "unknown";

export type CloudProvider =
  | "alchemy"
  | "cloudflare"
  | "aws"
  | "gcp"
  | "docker"
  | "other";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

/** Input the user must correct. The CLI reports it without a stack trace and exits 2. */
export class InvalidInputError extends Error {
  override name = "InvalidInputError";
}

export class InvalidSeverityError extends Error {
  constructor(value: unknown, source: string) {
    super(
      `Invalid ${source} severity ${JSON.stringify(value) ?? "(missing)"}. Expected one of: ${Object.keys(SEVERITY_ORDER).join(", ")}.`,
    );
    this.name = "InvalidSeverityError";
  }
}

/**
 * Normalizes a user-supplied severity (case-insensitive) or throws.
 * An unrecognized severity must never reach a threshold comparison: it has no
 * rank, so every comparison is false and the gate silently passes.
 */
export function parseSeverity(value: unknown, source: string): Severity {
  const normalized = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (!Object.hasOwn(SEVERITY_ORDER, normalized)) {
    throw new InvalidSeverityError(value, source);
  }
  return normalized as Severity;
}

export interface SourceSpan {
  filePath: string;
  startOffset: number;
  endOffset: number;
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface PropertyValue {
  kind:
    | "literal"
    | "env"
    | "redacted"
    | "reference"
    | "dynamic"
    | "object"
    | "array";
  raw?: string;
  value?: unknown;
  envVarName?: string;
  isRedacted?: boolean;
  properties?: Record<string, PropertyValue>;
  items?: PropertyValue[];
  span?: SourceSpan;
}

export interface UnencryptedStateSecret {
  stateFile: string;
  resourceId: string;
  keyPath: string;
  maskedPreview: string;
  reason: string;
}

export interface ResourceNode {
  id: string;
  provider: CloudProvider;
  resourceType: string;
  rawConstructor: string;
  alchemyVersion: AlchemyVersion;
  stage?: string;
  properties: Record<string, PropertyValue>;
  configObjectSpan?: SourceSpan;
  callSpan?: SourceSpan;
  isStateful: boolean;
  isPublicEntrypoint: boolean;
  source?: SourceSpan;
  /** Security hints extracted from handler body (CORS, headers, KV TTL, auth guards) */
  handlerSignals?: {
    hasWildcardCors?: boolean;
    hasCorsCredentials?: boolean;
    servesHtml?: boolean;
    setsSecurityHeaders?: boolean;
    hasAuthGuard?: boolean;
    authReason?: string;
    authSource?: "handler" | "iap" | "access" | "annotation" | "config";
    hasRateLimitOrTurnstile?: boolean;
    kvWritesWithoutTtl?: Array<{ key: string; span?: SourceSpan }>;
    observedOperationsByTarget?: Record<string, string[]>;
  };
  stateMeta?: {
    presentInState: boolean;
    stateFile?: string;
    unencryptedSecrets?: UnencryptedStateSecret[];
  };
}

export type PrivilegeLevel =
  | "read"
  | "write"
  | "read-write"
  | "admin"
  | "invoke"
  | "unknown";

export interface BindingEdge {
  fromResourceId: string;
  toResourceId: string;
  grantedPrivilege: PrivilegeLevel;
  observedOperations?: string[];
  hasAuthGuard?: boolean;
  bindingSymbol?: string;
  source?: SourceSpan;
}

export interface StackNode {
  name: string;
  stage?: string;
  alchemyVersion: AlchemyVersion;
  stateBackend: "local" | "remote" | "unknown";
  hasStateEncryption: boolean;
  usesSecrets: boolean;
  defaultRemovalPolicy?: "retain" | "protect" | "destroy";
  source?: SourceSpan;
}

export interface StateHygieneContext {
  alchemyDirExists: boolean;
  alchemyDirGitIgnored: boolean;
  gitignorePath?: string;
  trackedStateFiles: string[];
  stateFiles: string[];
  unencryptedSecrets: UnencryptedStateSecret[];
  stateResources: Array<{
    id: string;
    resourceType: string;
    provider: CloudProvider;
    isStateful: boolean;
    stateFile: string;
    /** Namespace path + logical ID (Alchemy v2), e.g. "Media/Uploads" */
    fqn?: string;
    /** Stage directory the row was stored under (Alchemy v2) */
    stage?: string;
    removalPolicy?: string;
  }>;
}

export type PlanAction = "create" | "update" | "replace" | "delete" | "noop";

export interface PlanResourceChange {
  resourceId: string;
  resourceType: string;
  provider: CloudProvider;
  action: PlanAction;
  isStateful: boolean;
  /** The plan names the resource but its type could not be determined from source or state. */
  typeUnresolved?: boolean;
  details?: string;
}

export interface PrivilegeEscalationChange {
  fromResourceId: string;
  toResourceId: string;
  previousPrivilege?: PrivilegeLevel;
  newPrivilege: PrivilegeLevel;
  reason: string;
}

export interface PlanDiffSummary {
  source: "state-vs-ast" | "git-diff" | "alchemy-plan";
  changes: PlanResourceChange[];
  privilegeEscalations: PrivilegeEscalationChange[];
  newlyPublicResources: string[];
  blastRadius: "low" | "medium" | "high" | "critical";
}

/** A resource in source whose type alchesec does not know, so no rule looked at it. */
export interface UncoveredResource {
  id?: string;
  /** As called, with the canonical provider name: `AWS.EC2.Vpc`. */
  type: string;
  source?: SourceSpan;
}

export interface AlchemyGraph {
  rootDir: string;
  detectedVersion: AlchemyVersion;
  filesScanned: string[];
  fileContents: Record<string, string>;
  /** Files left out by the `include` / `exclude` config. */
  filesExcluded?: string[];
  stacks: StackNode[];
  resources: ResourceNode[];
  uncoveredResources?: UncoveredResource[];
  bindings: BindingEdge[];
  stateContext: StateHygieneContext;
  planDiff?: PlanDiffSummary;
}

export function offsetToLineColumn(
  source: string,
  offset: number,
): { line: number; column: number } {
  const clamped = Math.max(0, Math.min(offset, source.length));
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < clamped; i++) {
    if (source.charCodeAt(i) === 10) {
      line++;
      lastNewline = i;
    }
  }
  return { line, column: clamped - lastNewline };
}

export function createSpan(
  filePath: string,
  source: string,
  startOffset: number,
  endOffset: number,
): SourceSpan {
  const start = offsetToLineColumn(source, startOffset);
  const end = offsetToLineColumn(source, endOffset);
  return {
    filePath,
    startOffset,
    endOffset,
    startLine: start.line,
    startColumn: start.column,
    endLine: end.line,
    endColumn: end.column,
  };
}
