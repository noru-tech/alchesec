import { existsSync, readFileSync } from "node:fs";
import { stripVTControlCharacters } from "node:util";
import type {
  AlchemyGraph,
  PlanDiffSummary,
  PlanResourceChange,
  PrivilegeEscalationChange,
  PrivilegeLevel,
} from "@alchesec/core";
import { classifyResourceType, looksStatefulByName } from "./resource-type.ts";

const PRIVILEGE_RANK: Record<PrivilegeLevel, number> = {
  unknown: 0,
  invoke: 1,
  read: 1,
  write: 2,
  "read-write": 3,
  admin: 4,
};

function computeBlastRadius(
  changes: PlanResourceChange[],
  escalations: PrivilegeEscalationChange[],
  newlyPublic: string[],
): PlanDiffSummary["blastRadius"] {
  const destructiveStateful = changes.some(
    (c) => c.isStateful && (c.action === "delete" || c.action === "replace"),
  );
  if (destructiveStateful) return "critical";
  if (escalations.length > 0 || newlyPublic.length > 0) return "high";
  if (changes.some((c) => c.action === "delete" || c.action === "replace")) return "medium";
  return "low";
}

/** Whether an ID is still written as a string literal somewhere in the given sources. */
function isMentionedInSource(sources: string[], id: string): boolean {
  return sources.some((src) =>
    ['"', "'", "`"].some((quote) => src.includes(`${quote}${id}${quote}`)),
  );
}

/** Scanned files plus the ones left out by config: excluding a file does not delete its resources. */
function projectSources(graph: AlchemyGraph): string[] {
  const excluded = (graph.filesExcluded ?? []).filter((f) => existsSync(f));
  return [...Object.values(graph.fileContents), ...excluded.map((f) => readFileSync(f, "utf8"))];
}

/**
 * Compares desired AST resources against existing `.alchemy/state/*.json` snapshot
 * to surface destructive deletions of stateful resources without needing cloud credentials.
 *
 * Pass `stage` to ignore state rows of other stages. A row counts as deleted only when neither
 * its ID nor an enclosing namespace appears in source: resource types missing from the catalog,
 * and children created by constructs (`Site/Bucket`), are not extracted as AST resources.
 */
export function computeStateVsAstDiff(
  graph: AlchemyGraph,
  options: { stage?: string } = {},
): PlanDiffSummary {
  const stateRows = graph.stateContext.stateResources.filter(
    (s) => !options.stage || !s.stage || s.stage === options.stage,
  );
  const desiredIds = new Set(graph.resources.map((r) => r.id));
  const sources = projectSources(graph);
  const stateById = new Map(stateRows.map((s) => [s.id, s]));

  const changes: PlanResourceChange[] = [];

  for (const res of graph.resources) {
    if (!stateById.has(res.id)) {
      changes.push({
        resourceId: res.id,
        resourceType: res.resourceType,
        provider: res.provider,
        action: "create",
        isStateful: res.isStateful,
      });
    } else {
      changes.push({
        resourceId: res.id,
        resourceType: res.resourceType,
        provider: res.provider,
        action: "update",
        isStateful: res.isStateful,
      });
    }
  }

  const seenDeletes = new Set<string>();
  for (const stateRes of stateRows) {
    // The same resource is stored once per stage.
    const key = `${stateRes.fqn ?? stateRes.id}|${stateRes.resourceType}`;
    const idPath = [stateRes.id, ...(stateRes.fqn?.split("/") ?? [])];
    if (
      !seenDeletes.has(key) &&
      !idPath.some((id) => desiredIds.has(id) || isMentionedInSource(sources, id))
    ) {
      seenDeletes.add(key);
      // Alchemy orphans "retain" resources and refuses to delete "protect" ones.
      const kept = stateRes.removalPolicy === "retain" || stateRes.removalPolicy === "protect";
      changes.push({
        resourceId: stateRes.id,
        resourceType: stateRes.resourceType,
        provider: stateRes.provider,
        action: kept ? "noop" : "delete",
        isStateful: stateRes.isStateful,
        details: `Present in ${stateRes.stateFile} but removed from Alchemy source${kept ? ` (kept by removal policy "${stateRes.removalPolicy}")` : ""}`,
      });
    }
  }

  const newlyPublicResources = graph.resources
    .filter((r) => r.isPublicEntrypoint && !stateById.has(r.id))
    .map((r) => r.id);

  return {
    source: "state-vs-ast",
    changes,
    privilegeEscalations: [],
    newlyPublicResources,
    blastRadius: computeBlastRadius(changes, [], newlyPublicResources),
  };
}

/**
 * Compares a base AlchemyGraph (e.g. from origin/main) against a head AlchemyGraph
 * to flag destructive removals, binding privilege escalations, and newly public endpoints.
 */
export function compareGraphs(
  baseGraph: AlchemyGraph,
  headGraph: AlchemyGraph,
): PlanDiffSummary {
  const baseById = new Map(baseGraph.resources.map((r) => [r.id, r]));
  const headById = new Map(headGraph.resources.map((r) => [r.id, r]));
  const changes: PlanResourceChange[] = [];

  for (const headRes of headGraph.resources) {
    const prev = baseById.get(headRes.id);
    if (!prev) {
      changes.push({
        resourceId: headRes.id,
        resourceType: headRes.resourceType,
        provider: headRes.provider,
        action: "create",
        isStateful: headRes.isStateful,
      });
    } else if (prev.resourceType !== headRes.resourceType) {
      changes.push({
        resourceId: headRes.id,
        resourceType: headRes.resourceType,
        provider: headRes.provider,
        action: "replace",
        isStateful: headRes.isStateful || prev.isStateful,
        details: `Resource type changed from ${prev.resourceType} to ${headRes.resourceType}`,
      });
    }
  }

  for (const baseRes of baseGraph.resources) {
    if (!headById.has(baseRes.id)) {
      changes.push({
        resourceId: baseRes.id,
        resourceType: baseRes.resourceType,
        provider: baseRes.provider,
        action: "delete",
        isStateful: baseRes.isStateful,
        details: "Resource removed compared to base revision",
      });
    }
  }

  // Binding privilege escalations
  const baseBindingMap = new Map(
    baseGraph.bindings.map((b) => [`${b.fromResourceId}->${b.toResourceId}`, b]),
  );
  const privilegeEscalations: PrivilegeEscalationChange[] = [];

  for (const headBinding of headGraph.bindings) {
    const key = `${headBinding.fromResourceId}->${headBinding.toResourceId}`;
    const prev = baseBindingMap.get(key);
    if (!prev) {
      if (PRIVILEGE_RANK[headBinding.grantedPrivilege] >= PRIVILEGE_RANK.write) {
        privilegeEscalations.push({
          fromResourceId: headBinding.fromResourceId,
          toResourceId: headBinding.toResourceId,
          newPrivilege: headBinding.grantedPrivilege,
          reason: `New ${headBinding.grantedPrivilege} binding added to ${headBinding.toResourceId}`,
        });
      }
    } else if (
      PRIVILEGE_RANK[headBinding.grantedPrivilege] > PRIVILEGE_RANK[prev.grantedPrivilege]
    ) {
      privilegeEscalations.push({
        fromResourceId: headBinding.fromResourceId,
        toResourceId: headBinding.toResourceId,
        previousPrivilege: prev.grantedPrivilege,
        newPrivilege: headBinding.grantedPrivilege,
        reason: `Privilege escalated from ${prev.grantedPrivilege} to ${headBinding.grantedPrivilege}`,
      });
    }
  }

  const newlyPublicResources = headGraph.resources
    .filter((r) => {
      const prev = baseById.get(r.id);
      const isPublicNow =
        r.isPublicEntrypoint ||
        r.properties.publicAccess?.value === true ||
        r.properties.authType?.value === "NONE";
      const wasPublicBefore =
        prev &&
        (prev.isPublicEntrypoint ||
          prev.properties.publicAccess?.value === true ||
          prev.properties.authType?.value === "NONE");
      return isPublicNow && !wasPublicBefore;
    })
    .map((r) => r.id);

  return {
    source: "git-diff",
    changes,
    privilegeEscalations,
    newlyPublicResources,
    blastRadius: computeBlastRadius(changes, privilegeEscalations, newlyPublicResources),
  };
}

/** The text is not a plan, or its destructive rows could not all be read. */
export class InvalidPlanError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidPlanError";
  }
}

const V2_ACTIONS: Record<string, PlanResourceChange["action"]> = {
  create: "create",
  update: "update",
  adopted: "update",
  replace: "replace",
  delete: "delete",
  // Dropped from state while the cloud resource is kept (removal policy "retain").
  orphaned: "noop",
  noop: "noop",
};

function resolvePlannedType(
  fqn: string,
  graph: AlchemyGraph | undefined,
): Pick<PlanResourceChange, "resourceType" | "provider" | "isStateful"> | undefined {
  const logicalId = fqn.slice(fqn.lastIndexOf("/") + 1);
  const rows = graph?.stateContext.stateResources ?? [];
  const found =
    rows.find((s) => s.fqn === fqn) ??
    rows.find((s) => s.id === logicalId) ??
    graph?.resources.find((r) => r.id === logicalId);
  return (
    found && {
      resourceType: found.resourceType,
      provider: found.provider,
      isStateful: found.isStateful,
    }
  );
}

/**
 * Alchemy v2 rows are `[<FQN>] <action>`, with an optional `(local)`-style mode note. They carry
 * no resource type, so it is looked up in state and source.
 */
function parseV2Plan(lines: string[], graph: AlchemyGraph | undefined): PlanResourceChange[] {
  const rowRegex =
    /^\[([^\]]+)\] (create|update|adopted|replace|delete|orphaned|noop)((?: \([^)]*\))*)$/;
  const expected = { replace: 0, delete: 0 };
  const parsed = { replace: 0, delete: 0 };
  const changes: PlanResourceChange[] = [];
  let currentFqn: string | undefined;

  for (const line of lines) {
    if (line.startsWith("Plan:")) {
      for (const [, count, action] of line.matchAll(/(\d+) to (replace|delete)\b/g)) {
        expected[action as keyof typeof expected] += Number(count);
      }
      continue;
    }
    const match = rowRegex.exec(line);
    if (!match) continue;
    const fqn = match[1]!;
    const word = match[2]!;

    // Binding rows (`[Api/Uploads] create`) follow their resource. Removed ones print "unbind",
    // so a delete or replace row is always a resource.
    const isBinding =
      currentFqn !== undefined &&
      fqn.startsWith(`${currentFqn}/`) &&
      (word === "create" || word === "update" || word === "noop");
    if (isBinding) continue;
    currentFqn = fqn;

    if (word === "replace" || word === "delete") parsed[word]++;
    const known = resolvePlannedType(fqn, graph);
    const looksStateful = !known && looksStatefulByName(fqn);
    changes.push({
      resourceId: fqn,
      ...(known ?? {
        resourceType: "unknown type",
        provider: "alchemy",
        isStateful: looksStateful,
        typeUnresolved: true,
      }),
      action: V2_ACTIONS[word]!,
      details: line,
    });
  }

  for (const action of ["delete", "replace"] as const) {
    if (parsed[action] !== expected[action]) {
      throw new InvalidPlanError(
        `Plan announces ${expected[action]} resource(s) to ${action}, but ${parsed[action]} could be read. Pipe the complete, unmodified output of \`alchemy plan\`.`,
      );
    }
  }
  return changes;
}

/** Older symbol-style rows: "+ create Id (type)", "- delete Id (type)", "[delete] Id (type)". */
function parseLegacyPlan(lines: string[]): PlanResourceChange[] {
  const lineRegex =
    /^\s*(?:([+\-~!])|\[(create|update|replace|delete|destroy)\])\s*(create|update|replace|delete|destroy)?\s+([A-Za-z0-9_.:/-]+)(?:\s+\(([^)]+)\))?/i;
  const changes: PlanResourceChange[] = [];
  for (const line of lines) {
    const match = lineRegex.exec(line);
    if (!match) continue;
    const symbol = match[1];
    const word = (match[2] ?? match[3] ?? "").toLowerCase();
    let action: PlanResourceChange["action"] = "update";
    if (symbol === "+" || word === "create") action = "create";
    else if (symbol === "-" || word === "delete" || word === "destroy") action = "delete";
    else if (symbol === "!" || word === "replace") action = "replace";

    const resourceId = match[4]!;
    const resourceType = match[5] ?? resourceId;
    const { provider, isStateful } = classifyResourceType(resourceType);
    changes.push({
      resourceId,
      resourceType,
      provider,
      action,
      isStateful: isStateful || looksStatefulByName(resourceId),
      details: line.trim(),
    });
  }
  return changes;
}

/**
 * Parses `alchemy plan` output into a PlanDiffSummary. `graph` supplies the resource types,
 * which Alchemy v2 plans do not print.
 *
 * Throws InvalidPlanError instead of returning an empty (passing) diff when the text is not a plan.
 */
export function parseAlchemyPlanOutput(stdout: string, graph?: AlchemyGraph): PlanDiffSummary {
  const lines = stripVTControlCharacters(stdout)
    .split(/\r?\n/)
    // Non-interactive output prefixes every line: `[12:00:00.000] INFO: `
    .map((line) => line.replace(/^\[\d{2}:\d{2}:\d{2}\.\d{3}\] [A-Z]+: /, "").trimEnd());

  const isV2 = lines.some((line) => line.startsWith("Plan:"));
  const changes = isV2 ? parseV2Plan(lines, graph) : parseLegacyPlan(lines);
  if (!isV2 && changes.length === 0) {
    throw new InvalidPlanError(
      "No Alchemy plan found on stdin. Check that `alchemy plan` succeeded, and do not use --log-format json.",
    );
  }

  return {
    source: "alchemy-plan",
    changes,
    privilegeEscalations: [],
    newlyPublicResources: [],
    blastRadius: computeBlastRadius(changes, [], []),
  };
}
