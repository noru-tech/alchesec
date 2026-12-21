import type { SecurityRule } from "@alchesec/core";
import { ALCHEMY_CORE_RULES } from "./packs/alchemy-core.ts";
import { AWS_RULES } from "./packs/aws.ts";
import { CLOUDFLARE_RULES } from "./packs/cloudflare.ts";
import { GCP_RULES } from "./packs/gcp.ts";
import { GCP_PLATFORM_RULES } from "./packs/gcp-platform.ts";

export { ALCHEMY_CORE_RULES } from "./packs/alchemy-core.ts";
export { AWS_RULES } from "./packs/aws.ts";
export { CLOUDFLARE_RULES } from "./packs/cloudflare.ts";
export { GCP_RULES } from "./packs/gcp.ts";
export { GCP_PLATFORM_RULES } from "./packs/gcp-platform.ts";

export const ALL_RULES: SecurityRule[] = [
  ...ALCHEMY_CORE_RULES,
  ...CLOUDFLARE_RULES,
  ...AWS_RULES,
  ...GCP_RULES,
  ...GCP_PLATFORM_RULES,
];

export function getRuleById(ruleId: string): SecurityRule | undefined {
  const upper = ruleId.toUpperCase();
  return ALL_RULES.find((r) => r.id === upper);
}
