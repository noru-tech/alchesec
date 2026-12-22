import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import type {
  AlchemyGraph,
  UnencryptedStateSecret,
} from "@alchesec/core";
import { classifyResourceType } from "./resource-type.ts";

const SENSITIVE_KEY_PATTERN =
  /(secret|password|passwd|token|api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?token|connection[_-]?string|database[_-]?url|db[_-]?url|webhook[_-]?secret|jwt|signing[_-]?key)/i;

const SECRET_VALUE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "Private key PEM", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { label: "GitHub token", regex: /\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b/ },
  { label: "Stripe secret key", regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { label: "Postgres/DB URL with credentials", regex: /\bpostgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@/i },
  { label: "OpenAI / Anthropic API key", regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b/ },
];

function maskValue(raw: string): string {
  if (raw.length <= 6) return "***";
  return `${raw.slice(0, 2)}${"*".repeat(Math.min(12, raw.length - 4))}${raw.slice(-2)}`;
}

function isEncryptedEnvelope(obj: Record<string, unknown>): boolean {
  return (
    "@secret" in obj ||
    "__sealed__" in obj ||
    "__alchemy_secret__" in obj ||
    ("ciphertext" in obj && "iv" in obj) ||
    ("encrypted" in obj && obj.encrypted === true)
  );
}

/** Marker Alchemy v2 writes for `Redacted` values. The value inside is plaintext. */
const REDACTED_MARKER = "__redacted__";

/** First line of a state file sealed by Alchemy v2 StateEncryption; the JSON body follows it. */
const SEALED_PREFIX = "alchemy:sealed:";

function parseStateFile(raw: string): unknown {
  return JSON.parse(raw.startsWith(SEALED_PREFIX) ? raw.slice(raw.indexOf("\n") + 1) : raw);
}

function walkStateObject(
  value: unknown,
  pathParts: string[],
  stateFile: string,
  resourceId: string,
  findings: UnencryptedStateSecret[],
): void {
  if (value === null || value === undefined) return;

  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed.length < 8) return;
    if (/^(?:\$\{|env:|redacted|\[redacted\])/i.test(trimmed)) return;

    const keyName = pathParts[pathParts.length - 1] ?? "";
    for (const pat of SECRET_VALUE_PATTERNS) {
      if (pat.regex.test(trimmed)) {
        findings.push({
          stateFile,
          resourceId,
          keyPath: pathParts.join("."),
          maskedPreview: maskValue(trimmed),
          reason: `Plaintext ${pat.label} stored outside encrypted secret envelope`,
        });
        return;
      }
    }

    if (SENSITIVE_KEY_PATTERN.test(keyName) && !/^(true|false|none|null|undefined|placeholder|example)$/i.test(trimmed)) {
      findings.push({
        stateFile,
        resourceId,
        keyPath: pathParts.join("."),
        maskedPreview: maskValue(trimmed),
        reason: `Sensitive key "${keyName}" stored as plaintext string instead of {"@secret": ...}`,
      });
    }
    return;
  }

  if (Array.isArray(value)) {
    value.forEach((item, idx) =>
      walkStateObject(item, [...pathParts, `[${idx}]`], stateFile, resourceId, findings),
    );
    return;
  }

  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    if (isEncryptedEnvelope(record)) {
      // Encrypted secret envelope — safe!
      return;
    }
    if (REDACTED_MARKER in record) {
      const inner = record[REDACTED_MARKER];
      if (inner === null || inner === undefined || inner === "") return;
      findings.push({
        stateFile,
        resourceId,
        keyPath: pathParts.join("."),
        // Known secrets: reveal nothing unless long enough that two characters per end are harmless.
        maskedPreview: typeof inner === "string" && inner.length >= 16 ? maskValue(inner) : "***",
        reason: "Redacted value stored in plaintext because the state store has no StateEncryption",
      });
      return;
    }
    for (const [k, v] of Object.entries(record)) {
      walkStateObject(v, [...pathParts, k], stateFile, resourceId, findings);
    }
  }
}

function collectJsonFiles(dir: string): string[] {
  const out: string[] = [];
  function walk(curr: string): void {
    let entries: string[];
    try {
      entries = readdirSync(curr);
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = join(curr, entry);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) walk(full);
      else if (st.isFile() && entry.endsWith(".json")) out.push(full);
    }
  }
  walk(dir);
  return out;
}

function findRepoRoot(startDir: string): string {
  let curr = resolve(startDir);
  while (true) {
    if (existsSync(join(curr, ".git"))) return curr;
    const parent = dirname(curr);
    if (parent === curr) return resolve(startDir);
    curr = parent;
  }
}

function checkGitTrackedAlchemyFiles(rootDir: string, repoRoot: string): string[] {
  if (!existsSync(join(repoRoot, ".git"))) return [];
  const relSubdir = relative(repoRoot, rootDir);
  const targetPath = relSubdir ? join(relSubdir, ".alchemy") : ".alchemy";
  try {
    const proc = spawnSync("git", ["ls-files", targetPath], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    if (proc.status !== 0) return [];
    const output = (proc.stdout ?? "").trim();
    return output ? output.split("\n").map((l) => l.trim()).filter(Boolean) : [];
  } catch {
    return [];
  }
}

function isAlchemyIgnoredInGitignore(gitignoreText: string, relSubdir: string): boolean {
  const lines = gitignoreText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));
  const normalizedSub = relSubdir.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  return lines.some((l) => {
    const clean = l.replace(/^\/+/, "");
    if (
      clean === ".alchemy" ||
      clean === ".alchemy/" ||
      clean === ".alchemy/**" ||
      clean === "**/.alchemy" ||
      clean === "**/.alchemy/"
    ) {
      return true;
    }
    if (
      normalizedSub &&
      (clean === `${normalizedSub}/.alchemy` ||
        clean === `${normalizedSub}/.alchemy/` ||
        clean === `${normalizedSub}/.alchemy/**`)
    ) {
      return true;
    }
    return false;
  });
}

export function enrichGraphWithState(graph: AlchemyGraph): void {
  const rootDir = resolve(graph.rootDir);
  const repoRoot = findRepoRoot(rootDir);
  const alchemyDir = join(rootDir, ".alchemy");
  const localGitignore = join(rootDir, ".gitignore");
  const rootGitignore = join(repoRoot, ".gitignore");
  const relSubdir = relative(repoRoot, rootDir);

  const alchemyDirExists = existsSync(alchemyDir);
  let alchemyDirGitIgnored = false;
  let resolvedGitignorePath: string | undefined;

  if (existsSync(localGitignore)) {
    resolvedGitignorePath = localGitignore;
    const gitignoreText = readFileSync(localGitignore, "utf8");
    graph.fileContents[localGitignore] = gitignoreText;
    if (isAlchemyIgnoredInGitignore(gitignoreText, "")) {
      alchemyDirGitIgnored = true;
    }
  }
  if (!alchemyDirGitIgnored && rootGitignore !== localGitignore && existsSync(rootGitignore)) {
    resolvedGitignorePath = resolvedGitignorePath ?? rootGitignore;
    const gitignoreText = readFileSync(rootGitignore, "utf8");
    graph.fileContents[rootGitignore] = gitignoreText;
    if (isAlchemyIgnoredInGitignore(gitignoreText, relSubdir)) {
      alchemyDirGitIgnored = true;
    }
  }

  const trackedStateFiles = checkGitTrackedAlchemyFiles(rootDir, repoRoot);
  const stateFiles = alchemyDirExists ? collectJsonFiles(alchemyDir) : [];
  const unencryptedSecrets: UnencryptedStateSecret[] = [];
  const stateResources: AlchemyGraph["stateContext"]["stateResources"] = [];

  for (const stateFile of stateFiles) {
    let parsed: unknown;
    try {
      const raw = readFileSync(stateFile, "utf8");
      parsed = parseStateFile(raw);
    } catch {
      continue;
    }

    if (typeof parsed !== "object" || parsed === null) continue;
    const obj = parsed as Record<string, unknown>;
    const relFile = relative(rootDir, stateFile);

    // v2 rows: { fqn, logicalId, resourceType, ... } with `kind` absent, "resource", or "action".
    // v1 rows: { id, fqn, kind: "cloudflare::Worker", ... }.
    // Other files (`__stack_output__.json`, `state.format.json`) are scanned for secrets only.
    const str = (key: string) => (typeof obj[key] === "string" ? (obj[key] as string) : undefined);
    const rowId = str("logicalId") ?? str("id") ?? str("fqn");
    const resourceId = rowId ?? relFile.replace(/\.json$/, "");
    const kind = str("kind");
    const typeStr = str("resourceType") ?? (kind === "resource" ? undefined : kind) ?? str("type");

    if (rowId && typeStr && kind !== "action") {
      const isV2 = str("logicalId") !== undefined;
      stateResources.push({
        id: rowId,
        resourceType: typeStr,
        ...classifyResourceType(typeStr),
        stateFile: relFile,
        // .alchemy/state/<stack>/<stage>/<fqn>.json
        ...(isV2 && { fqn: str("fqn"), stage: basename(dirname(stateFile)) }),
        removalPolicy: str("removalPolicy"),
      });
    }

    walkStateObject(obj, [], stateFile, resourceId, unencryptedSecrets);
  }

  graph.stateContext = {
    alchemyDirExists,
    alchemyDirGitIgnored,
    gitignorePath: resolvedGitignorePath,
    trackedStateFiles,
    stateFiles,
    unencryptedSecrets,
    stateResources,
  };
}
