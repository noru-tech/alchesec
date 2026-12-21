import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { AlchesecConfig } from "./config-types.ts";

export {
  defineConfig,
  type AlchesecConfig,
  type AuthenticatedEntrypointConfig,
  type AuthenticatedEntrypointEntry,
  type IgnoreEntry,
  type PresetName,
  type RuleOverride,
} from "./config-types.ts";

export async function loadConfig(rootDir: string): Promise<AlchesecConfig> {
  const candidates = [
    "alchesec.config.ts",
    "alchesec.config.js",
    "alchesec.config.mjs",
    ".alchesecrc.json",
  ];

  for (const filename of candidates) {
    const fullPath = resolve(rootDir, filename);
    if (!existsSync(fullPath)) continue;

    if (filename.endsWith(".json")) {
      const text = readFileSync(fullPath, "utf8");
      return JSON.parse(text) as AlchesecConfig;
    }

    const mod = (await import(fullPath)) as { default?: AlchesecConfig };
    if (mod.default && typeof mod.default === "object") {
      return mod.default;
    }
  }

  return {};
}
