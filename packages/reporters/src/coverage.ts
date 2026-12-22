import type { ScanSummary } from "@alchesec/core/browser";

const MAX_TYPES = 8;

/** One-line notice about resources no rule looked at, or undefined when there are none. */
export function describeUncovered({ coverage }: ScanSummary): string | undefined {
  const { coveredResources, uncoveredResources: uncovered, uncoveredTypes } = coverage;
  if (uncovered === 0) return undefined;
  const types = uncoveredTypes
    .slice(0, MAX_TYPES)
    .map(({ type, count }) => (count > 1 ? `${type} ×${count}` : type));
  const more = uncoveredTypes.length - types.length;
  return `${uncovered} of ${coveredResources + uncovered} resources not checked (no rules for their type yet): ${types.join(", ")}${more > 0 ? `, and ${more} more type(s)` : ""}`;
}
