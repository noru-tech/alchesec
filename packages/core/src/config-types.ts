import type { CloudProvider, Severity } from "./ir.ts";

export type PresetName = "default" | "strict" | "soc2" | "iso27001";

export interface RuleOverride {
  enabled?: boolean;
  severity?: Severity;
  options?: Record<string, unknown>;
}

export interface IgnoreEntry {
  ruleId: string;
  resourceId?: string;
  file?: string;
  reason: string;
}

export interface AuthenticatedEntrypointEntry {
  /** Resource ID or wildcard pattern (e.g. "ServiceApi", "Service*") */
  resourceId: string;
  /** Audit reason describing where authentication is enforced (e.g. "Clerk JWT + API keys in apps/api") */
  reason: string;
  /** Optional stage restriction (applies to all stages when omitted) */
  stages?: string[];
}

export type AuthenticatedEntrypointConfig =
  | string
  | AuthenticatedEntrypointEntry;

export interface AlchesecConfig {
  preset?: PresetName;
  providers?: CloudProvider[];
  stage?: string;
  failOn?: Severity;
  deep?: boolean;
  /**
   * Globs, relative to the scanned directory, that limit which source files are scanned
   * (e.g. `["infra/**"]`). Naming a directory covers everything below it.
   */
  include?: string[];
  /** Globs of source files to leave out. Wins over `include`. */
  exclude?: string[];
  rules?: Record<string, RuleOverride>;
  ignore?: IgnoreEntry[];
  /**
   * Public entrypoints that enforce authentication in application code outside
   * the IaC directory (e.g. Clerk, Auth0, OAuth/JWT middleware, API keys).
   * Recognized by `alchesec verify` (`attack-path`), `ALC-PATH-001`, and `GCP-FN-001`,
   * and surfaced transparently in verification assumptions for auditability.
   */
  authenticatedEntrypoints?: AuthenticatedEntrypointConfig[];
}

export function defineConfig(config: AlchesecConfig): AlchesecConfig {
  return config;
}
