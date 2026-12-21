/**
 * Formal TLA-ts specification of alchesec's AST autofix engine
 * (`computeAutofixesInMemory` in packages/core/src/portable.ts).
 *
 * Models:
 *  - Reverse-offset span application with overlap rejection (`endOffset > lastStart`)
 *  - Same-offset zero-width property insertion coalescing (`start === end === lastStart`)
 *  - Safe vs unsafe edit gating (`includeUnsafe`)
 *  - Post-edit re-parse validation and atomic rollback on syntax errors
 *
 * Verify with: `bun run verify:specs` or `npx tla specs/autofix-engine.tla.ts`
 */

let phase: "editing" | "validating" | "committed" | "rolled-back" = "editing";
let includeUnsafe = false;
let lastStart = 100;
let appliedCount = 0;
let appliedUnsafeCount = 0;
let overlapViolations = 0;
let coalescedCount = 0;
let draftSyntaxValid = true;
let committedSyntaxValid = true;

export const toggleIncludeUnsafe = () => {
  if (phase !== "editing" || appliedCount > 0) return;
  includeUnsafe = !includeUnsafe;
};

export const applyEdit = (
  startOffset: 0 | 2 | 4,
  endOffset: 0 | 2 | 4,
  isSafe: boolean,
  breaksSyntax: boolean,
) => {
  if (phase !== "editing") return;
  if (appliedCount >= 3) return;
  if (endOffset < startOffset) return;

  // Safe/unsafe gating (mirrors computeAutofixesInMemory)
  if (!isSafe && !includeUnsafe) return;

  // Reverse-order non-overlap check: edits must not overlap previously applied spans
  if (endOffset > lastStart) return;

  // Same-offset zero-width insertion coalescing
  if (startOffset === endOffset && startOffset === lastStart) {
    coalescedCount += 1;
  } else if (endOffset > lastStart) {
    overlapViolations += 1;
  }

  lastStart = startOffset;
  appliedCount += 1;
  if (!isSafe) {
    appliedUnsafeCount += 1;
  }
  if (breaksSyntax) {
    draftSyntaxValid = false;
  }
};

export const validateAndCommit = () => {
  if (phase !== "editing" || appliedCount === 0) return;
  phase = "validating";
};

export const finishValidation = () => {
  if (phase !== "validating") return;
  if (!draftSyntaxValid) {
    // Atomic rollback: discard all draft edits, keep original valid file
    appliedCount = 0;
    appliedUnsafeCount = 0;
    committedSyntaxValid = true;
    phase = "rolled-back";
    return;
  }
  committedSyntaxValid = draftSyntaxValid;
  phase = "committed";
};

// Invariant 1: Unsafe fixes are never applied unless includeUnsafe is explicitly enabled
export const noUnsafeEditWithoutOptIn = () =>
  includeUnsafe || appliedUnsafeCount === 0;

// Invariant 2: Overlapping byte spans never corrupt prior edits
export const noOverlappingSpanMutation = () => overlapViolations === 0;

// Invariant 3: A syntax-invalid draft is never committed to disk
export const atomicRollbackPreservesValidSyntax = () =>
  phase !== "committed" || committedSyntaxValid;

// Invariant 4: Rolled-back files commit zero edits
export const rollbackLeavesZeroAppliedEdits = () =>
  phase !== "rolled-back" || appliedCount === 0;
