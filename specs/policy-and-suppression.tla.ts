/**
 * Formal TLA-ts specification of alchesec's inline suppression audit trail
 * and Effect deploy-time policy guardrail (`packages/core/src/engine-core.ts`
 * and `packages/policy/src/index.ts`).
 *
 * Models:
 *  - Inline `alchesec-ignore` suppressions with/without audit reasons
 *  - Mandatory audit-trail preservation (`ALC-SUPPRESS-001` warning on missing reason)
 *  - Production stage-filtered policy blocking for critical/high findings
 *
 * Verify with: `bun run verify:specs` or `npx tla specs/policy-and-suppression.tla.ts`
 */

let stage: "prod" | "dev" = "prod";
let phase: "collecting" | "evaluated" = "collecting";
let activeCriticalOrHigh = 0;
let suppressedCount = 0;
let auditRecordCount = 0;
let missingReasonSuppressions = 0;
let missingReasonWarnings = 0;
let deployAllowed = false;
let policyBlocked = false;

export const selectStage = (nextStage: "prod" | "dev") => {
  if (phase !== "collecting") return;
  if (activeCriticalOrHigh > 0 || suppressedCount > 0) return;
  stage = nextStage;
};

export const recordFinding = (
  severity: "critical" | "high" | "low",
  hasInlineIgnore: boolean,
  hasAuditReason: boolean,
) => {
  if (phase !== "collecting") return;
  if (activeCriticalOrHigh + suppressedCount >= 3) return;

  if (hasInlineIgnore) {
    suppressedCount += 1;
    auditRecordCount += 1;
    if (!hasAuditReason) {
      missingReasonSuppressions += 1;
      missingReasonWarnings += 1;
    }
    return;
  }

  if (severity === "critical" || severity === "high") {
    activeCriticalOrHigh += 1;
  }
};

export const evaluateDeployGuard = () => {
  if (phase !== "collecting") return;
  phase = "evaluated";

  // Mirrors Alchesec.guard({ stageFilter: "prod", failOn: "high" })
  if (stage === "prod" && activeCriticalOrHigh > 0) {
    policyBlocked = true;
    deployAllowed = false;
  } else {
    policyBlocked = false;
    deployAllowed = true;
  }
};

// Invariant 1: Every suppressed finding has a recorded audit trail entry
export const everySuppressionHasAuditRecord = () =>
  suppressedCount === auditRecordCount;

// Invariant 2: A suppression without an explicit reason always produces a warning
export const missingReasonAlwaysWarns = () =>
  missingReasonSuppressions === missingReasonWarnings;

// Invariant 3: Production deploys are never allowed while unsuppressed critical/high findings exist
export const prodGuardBlocksActiveCriticalOrHigh = () =>
  !(stage === "prod" && activeCriticalOrHigh > 0 && deployAllowed);

// Invariant 4: Non-prod stages are not blocked by a prod-only stageFilter
export const devStageNotBlockedByProdFilter = () =>
  !(stage === "dev" && policyBlocked);
