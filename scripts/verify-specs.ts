#!/usr/bin/env bun
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { check, compile, formatValue } from "tla";

const root = resolve(import.meta.dir, "..");
const specsDir = resolve(root, "specs");

const files = readdirSync(specsDir)
  .filter((f) => f.endsWith(".tla.ts"))
  .sort();

if (files.length === 0) {
  console.error("No specs/*.tla.ts files found.");
  process.exit(1);
}

let failed = 0;

for (const file of files) {
  const fullPath = resolve(specsDir, file);
  const source = readFileSync(fullPath, "utf8");
  const started = performance.now();

  const compiled = await compile({ source, fileName: fullPath });
  const result = await check({
    ...compiled,
    onPrint: () => {},
  });
  const elapsed = Math.round(performance.now() - started);

  if (result.status === "success") {
    console.log(
      `✓ ${file}: PROVED (${result.distinctStates} distinct states, ${result.generatedStates} generated, depth ${result.depth}, ${elapsed}ms)`,
    );
  } else {
    failed++;
    console.error(
      `✗ ${file}: FAILED (${result.status}${result.violation ? ` — ${result.violation.name}` : ""})`,
    );
    for (const step of result.violation?.trace ?? []) {
      const stateStr = Object.entries(step.state ?? {})
        .filter(([k]) => !k.startsWith("__") && k !== "pc")
        .map(([k, v]) => `${k}=${formatValue(v)}`)
        .join(", ");
      console.error(`    ${step.action ?? "Initial"}: ${stateStr}`);
    }
  }
}

if (failed > 0) {
  process.exit(1);
}
console.log(`All ${files.length} formal TLA-ts specs proved.`);
