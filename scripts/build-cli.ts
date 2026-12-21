#!/usr/bin/env bun
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const cliDir = resolve(root, "packages/cli");
const outDir = resolve(cliDir, "dist");

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

const buildResult = await Bun.build({
  entrypoints: [
    resolve(cliDir, "src/bin.ts"),
    resolve(cliDir, "src/index.ts"),
    resolve(cliDir, "src/policy.ts"),
  ],
  outdir: outDir,
  target: "node",
  format: "esm",
  splitting: true,
  sourcemap: "linked",
  minify: false,
  external: ["oxc-parser", "typescript", "tla"],
});

if (!buildResult.success) {
  for (const log of buildResult.logs) {
    console.error(log);
  }
  process.exit(1);
}

chmodSync(resolve(outDir, "bin.js"), 0o755);

// Rewrite relative repo links in README.md to absolute GitHub URLs so every link & image works on npmjs.com
const rootReadme = readFileSync(resolve(root, "README.md"), "utf8");
const npmReadme = rootReadme.replace(
  /\]\(\.\/([^)]+)\)/g,
  "](https://github.com/noru-tech/alchesec/blob/main/$1)",
);
writeFileSync(resolve(cliDir, "README.md"), npmReadme, "utf8");
copyFileSync(resolve(root, "LICENSE"), resolve(cliDir, "LICENSE"));

console.log(
  `Built alchesec CLI bundle (${buildResult.outputs.length} artifact(s)) -> ${outDir}`,
);
