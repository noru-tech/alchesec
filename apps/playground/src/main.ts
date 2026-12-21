import type { Finding, PresetName, ScanResult } from "@alchesec/core/browser";
import {
  renderExport,
  runBrowserAutofix,
  runBrowserScan,
} from "./browser-engine.ts";
import { PLAYGROUND_PRESETS } from "./presets.ts";

type ActiveTab = "findings" | "compliance" | "exports" | "setup";
type ExportFormat = "sarif" | "noru" | "markdown" | "json";

interface AppState {
  code: string;
  presetId: string;
  stage: string;
  rulePreset: PresetName;
  activeTab: ActiveTab;
  exportFormat: ExportFormat;
  previousCode: string | null;
  bannerMessage: string | null;
  lastScan: ScanResult | null;
  parseError?: string;
  selectedLine: number | null;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function encodeShareHash(code: string, stage: string, rulePreset: PresetName): string {
  const bytes = new TextEncoder().encode(code);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `#code=${b64}&stage=${encodeURIComponent(stage)}&preset=${encodeURIComponent(rulePreset)}`;
}

function decodeShareHash(): { code?: string; stage?: string; rulePreset?: PresetName } {
  const hash = window.location.hash.replace(/^#/, "");
  if (!hash) return {};
  const params = new URLSearchParams(hash);
  const encoded = params.get("code");
  if (!encoded) return {};
  try {
    const pad = encoded.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(pad);
    const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
    const code = new TextDecoder().decode(bytes);
    return {
      code,
      stage: params.get("stage") ?? undefined,
      rulePreset: (params.get("preset") as PresetName | null) ?? undefined,
    };
  } catch {
    return {};
  }
}

const initialFromHash = decodeShareHash();
const defaultPreset = PLAYGROUND_PRESETS[0]!;

const state: AppState = {
  code: initialFromHash.code ?? defaultPreset.code,
  presetId: initialFromHash.code ? "custom" : defaultPreset.id,
  stage: initialFromHash.stage ?? defaultPreset.stage,
  rulePreset: initialFromHash.rulePreset ?? "default",
  activeTab: "findings",
  exportFormat: "sarif",
  previousCode: null,
  bannerMessage: null,
  lastScan: null,
  selectedLine: null,
};

const editorEl = document.getElementById("code-editor") as HTMLTextAreaElement;
const gutterEl = document.getElementById("line-gutter") as HTMLDivElement;
const presetBarEl = document.getElementById("preset-bar") as HTMLDivElement;
const stageSelectEl = document.getElementById("stage-select") as HTMLSelectElement;
const rulePresetSelectEl = document.getElementById("rule-preset-select") as HTMLSelectElement;
const autofixBtn = document.getElementById("autofix-btn") as HTMLButtonElement;
const undoBtn = document.getElementById("undo-btn") as HTMLButtonElement;
const resetBtn = document.getElementById("reset-btn") as HTMLButtonElement;
const shareBtn = document.getElementById("share-btn") as HTMLButtonElement;
const scanMetaEl = document.getElementById("scan-meta") as HTMLSpanElement;
const bannerEl = document.getElementById("status-banner") as HTMLDivElement;
const scoreCardsEl = document.getElementById("score-cards") as HTMLDivElement;
const tabBarEl = document.getElementById("tab-bar") as HTMLDivElement;
const tabPanelEl = document.getElementById("tab-panel") as HTMLDivElement;

function updateLineGutter(): void {
  const lines = state.code.split("\n").length;
  const severityByLine = new Map<number, string>();
  for (const f of state.lastScan?.activeFindings ?? []) {
    const line = f.span?.startLine;
    if (!line) continue;
    if (!severityByLine.has(line)) severityByLine.set(line, f.severity);
  }

  const html: string[] = [];
  for (let i = 1; i <= lines; i++) {
    const sev = severityByLine.get(i);
    const activeClass = state.selectedLine === i ? " line-selected" : "";
    const sevClass = sev ? ` line-${sev}` : "";
    html.push(`<div class="gutter-line${sevClass}${activeClass}">${i}</div>`);
  }
  gutterEl.innerHTML = html.join("");
}

function jumpToLine(line: number): void {
  state.selectedLine = line;
  updateLineGutter();
  const lines = state.code.split("\n");
  let offset = 0;
  for (let i = 0; i < Math.min(line - 1, lines.length); i++) {
    offset += (lines[i]?.length ?? 0) + 1;
  }
  editorEl.focus();
  editorEl.setSelectionRange(offset, offset + (lines[line - 1]?.length ?? 0));
  const approxLineHeight = 20.8;
  editorEl.scrollTop = Math.max(0, (line - 5) * approxLineHeight);
  gutterEl.scrollTop = editorEl.scrollTop;
}

function insertSuppression(finding: Finding): void {
  const targetLine = finding.span?.startLine ?? 1;
  const lines = state.code.split("\n");
  const idx = Math.max(0, Math.min(targetLine - 1, lines.length - 1));
  const indentMatch = /^(\s*)/.exec(lines[idx] ?? "");
  const indent = indentMatch?.[1] ?? "";
  state.previousCode = state.code;
  lines.splice(
    idx,
    0,
    `${indent}// alchesec-ignore ${finding.ruleId}: Intentional exception reviewed by security`,
  );
  state.code = lines.join("\n");
  editorEl.value = state.code;
  state.bannerMessage = `Inserted inline audit suppression for ${finding.ruleId} at line ${targetLine}.`;
  runScanAndRender();
}

function renderPresets(): void {
  presetBarEl.innerHTML = PLAYGROUND_PRESETS.map(
    (p) =>
      `<button class="preset-chip ${state.presetId === p.id ? "active" : ""}" role="tab" aria-selected="${state.presetId === p.id}" data-preset-id="${p.id}">${escapeHtml(p.label)}</button>`,
  ).join("");
}

function renderScoreCards(res: ScanResult): void {
  const s = res.summary;
  const scoreClass =
    s.securityScore >= 80 ? "good" : s.securityScore >= 50 ? "warn" : "bad";
  const soc2Class =
    s.compliance.soc2.scorePercent >= 80
      ? "good"
      : s.compliance.soc2.scorePercent >= 50
        ? "warn"
        : "bad";
  const isoClass =
    s.compliance.iso27001.scorePercent >= 80
      ? "good"
      : s.compliance.iso27001.scorePercent >= 50
        ? "warn"
        : "bad";

  scoreCardsEl.innerHTML = `
    <div class="score-cell">
      <div class="score-label">Security Score</div>
      <div class="score-row">
        <div class="score-value">${s.securityScore}<span>/100</span></div>
      </div>
      <div class="score-meter"><div class="score-meter-fill ${scoreClass}" style="width:${s.securityScore}%"></div></div>
      <div class="score-sub" title="${s.bySeverity.critical} critical, ${s.bySeverity.high} high, ${s.bySeverity.medium} medium, ${s.bySeverity.low} low">${s.bySeverity.critical}C · ${s.bySeverity.high}H · ${s.bySeverity.medium}M · ${s.bySeverity.low}L</div>
    </div>
    <div class="score-cell">
      <div class="score-label">SOC 2</div>
      <div class="score-row">
        <div class="score-value">${s.compliance.soc2.scorePercent}<span>%</span></div>
      </div>
      <div class="score-meter"><div class="score-meter-fill ${soc2Class}" style="width:${s.compliance.soc2.scorePercent}%"></div></div>
      <div class="score-sub">${s.compliance.soc2.controlsPassed.length}/${s.compliance.soc2.controlsEvaluated} controls passing</div>
    </div>
    <div class="score-cell">
      <div class="score-label">ISO 27001:2022</div>
      <div class="score-row">
        <div class="score-value">${s.compliance.iso27001.scorePercent}<span>%</span></div>
      </div>
      <div class="score-meter"><div class="score-meter-fill ${isoClass}" style="width:${s.compliance.iso27001.scorePercent}%"></div></div>
      <div class="score-sub">${s.compliance.iso27001.controlsPassed.length}/${s.compliance.iso27001.controlsEvaluated} controls passing</div>
    </div>
  `;
}

function renderTabs(res: ScanResult): void {
  const tabs: Array<{ id: ActiveTab; label: string }> = [
    { id: "findings", label: `Findings (${res.activeFindings.length})` },
    { id: "compliance", label: "Compliance" },
    { id: "exports", label: "SARIF / Noru" },
    { id: "setup", label: "CLI & MCP" },
  ];

  tabBarEl.innerHTML = tabs
    .map(
      (t) =>
        `<button class="tab-btn ${state.activeTab === t.id ? "active" : ""}" data-tab="${t.id}">${t.label}</button>`,
    )
    .join("");
}

function renderTabPanel(res: ScanResult): void {
  if (state.activeTab === "findings") {
    if (res.activeFindings.length === 0) {
      tabPanelEl.innerHTML = `
        <div class="empty-state">
          <div class="empty-icon">✓</div>
          <h3>Zero active security findings</h3>
          <p>All ${res.rulesEvaluated.length} rules passed on this Alchemy ${res.graph.detectedVersion} stack (${res.summary.suppressed} suppressed with audit reason).</p>
        </div>
      `;
      return;
    }

    const cards = res.activeFindings
      .map((f, idx) => {
        const line = f.span?.startLine;
        const compBadges = [
          ...(f.compliance.soc2?.map((c) => `<span class="meta-badge">SOC2 ${c}</span>`) ?? []),
          ...(f.compliance.iso27001?.map((c) => `<span class="meta-badge">ISO ${c}</span>`) ?? []),
          ...(f.compliance.cwe?.map((c) => `<span class="meta-badge">${c}</span>`) ?? []),
        ].join("");

        return `
          <article class="finding-card">
            <div class="finding-head">
              <div class="finding-title-row">
                <span class="sev-dot sev-${f.severity}" aria-hidden="true"></span>
                <span class="sev-label sev-${f.severity}">${f.severity}</span>
                <a class="rule-id-link" href="${escapeHtml(f.docsUrl)}" target="_blank" rel="noreferrer">${escapeHtml(f.ruleId)}</a>
                ${f.fix?.safe ? '<span class="fix-tag">autofix</span>' : ""}
              </div>
              <div class="finding-actions">
                ${line ? `<button class="mini-btn" data-jump-line="${line}">Line ${line}</button>` : ""}
                <button class="mini-btn" data-suppress-idx="${idx}">Ignore</button>
              </div>
            </div>
            <div class="finding-title">${escapeHtml(f.title)}</div>
            <p class="finding-msg">${escapeHtml(f.message)}</p>
            <div class="finding-fix">→ ${escapeHtml(f.remediation)}</div>
            <div class="finding-meta">${compBadges}</div>
          </article>
        `;
      })
      .join("");

    const suppressedHtml =
      res.suppressedFindings.length > 0
        ? `<div class="suppressed-box">
            <strong>${res.suppressedFindings.length} suppressed finding(s) with audit trail:</strong>
            <ul>
              ${res.suppressedFindings
                .map(
                  (sf) =>
                    `<li><code>${escapeHtml(sf.ruleId)}</code> (line ${sf.suppressed?.line ?? "?"}) — ${escapeHtml(sf.suppressed?.reason ?? "")}</li>`,
                )
                .join("")}
            </ul>
          </div>`
        : "";

    tabPanelEl.innerHTML = `<div class="findings-list">${cards}${suppressedHtml}</div>`;
    return;
  }

  if (state.activeTab === "compliance") {
    const frameworks = [
      { title: "SOC 2 Trust Services Criteria", data: res.summary.compliance.soc2 },
      { title: "ISO/IEC 27001:2022 Annex A", data: res.summary.compliance.iso27001 },
    ];

    tabPanelEl.innerHTML = frameworks
      .map(
        ({ title, data }) => `
        <section class="compliance-section">
          <div class="comp-header">
            <h3>${title}</h3>
            <span class="comp-pct">${data.scorePercent}% (${data.controlsPassed.length}/${data.controlsEvaluated})</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width:${data.scorePercent}%"></div>
          </div>
          ${
            data.controlsFailed.length > 0
              ? `<div class="comp-group">
                  <div class="comp-group-title fail">Failing Controls (${data.controlsFailed.length})</div>
                  ${data.controlsFailed
                    .map(
                      (c) => `
                    <div class="comp-row fail">
                      <span><strong>${escapeHtml(c.controlId)}</strong> — ${escapeHtml(c.title)}</span>
                      <span class="comp-rules">${c.ruleIds.map((id) => `<code>${id}</code>`).join(" ")}</span>
                    </div>`,
                    )
                    .join("")}
                </div>`
              : ""
          }
          <div class="comp-group">
            <div class="comp-group-title pass">Passing Controls (${data.controlsPassed.length})</div>
            <div class="passing-pills">
              ${data.controlsPassed.map((id) => `<span class="pass-pill"><span>✓</span>${escapeHtml(id)}</span>`).join("")}
            </div>
          </div>
        </section>`,
      )
      .join("");
    return;
  }

  if (state.activeTab === "exports") {
    const exportedText = renderExport(res, state.exportFormat);
    const formats: Array<{ id: ExportFormat; label: string }> = [
      { id: "sarif", label: "SARIF 2.1.0" },
      { id: "noru", label: "Noru Evidence JSON" },
      { id: "markdown", label: "GitHub PR Comment" },
      { id: "json", label: "JSON" },
    ];

    tabPanelEl.innerHTML = `
      <div class="export-toolbar">
        <div class="export-pills">
          ${formats
            .map(
              (fmt) =>
                `<button class="mini-btn ${state.exportFormat === fmt.id ? "active" : ""}" data-export-format="${fmt.id}">${fmt.label}</button>`,
            )
            .join("")}
        </div>
        <button class="mini-btn" id="copy-export-btn">Copy Output</button>
      </div>
      <pre class="code-output"><code>${escapeHtml(exportedText)}</code></pre>
    `;

    document.getElementById("copy-export-btn")?.addEventListener("click", async (e) => {
      await navigator.clipboard.writeText(exportedText);
      const btn = e.currentTarget as HTMLButtonElement;
      btn.textContent = "Copied!";
      setTimeout(() => {
        btn.textContent = "Copy Output";
      }, 1500);
    });
    return;
  }

  // CLI & MCP setup tab
  tabPanelEl.innerHTML = `
    <div class="setup-stack">
      <section class="setup-card">
        <h3>1. Run Locally (Bun or Node.js 20+)</h3>
        <pre class="code-output"><code>bunx alchesec scan . --deep --compliance
# Auto-harden safe findings in place:
bunx alchesec scan . --fix</code></pre>
      </section>
      <section class="setup-card">
        <h3>2. GitHub Action (PR Comments + Code Scanning SARIF)</h3>
        <pre class="code-output"><code>- uses: noru-tech/alchesec@v1
  with:
    deep: true
    preset: soc2
    fail-on: high
    comment-pr: true
    upload-sarif: true</code></pre>
      </section>
      <section class="setup-card">
        <h3>3. MCP Server (Claude Code / Cursor / Codex)</h3>
        <pre class="code-output"><code>{
  "mcpServers": {
    "alchesec": {
      "command": "npx",
      "args": ["-y", "alchesec", "mcp"]
    }
  }
}</code></pre>
      </section>
    </div>
  `;
}

function runScanAndRender(): void {
  const { result, parseError } = runBrowserScan(state.code, {
    stage: state.stage,
    preset: state.rulePreset,
  });
  state.lastScan = result;
  state.parseError = parseError;

  scanMetaEl.textContent = `Alchemy ${result.graph.detectedVersion} · ${result.graph.resources.length} resource(s) · ${result.rulesEvaluated.length} rules · ${result.durationMs}ms`;

  const safeFixable = result.activeFindings.filter((f) => f.fix?.safe).length;
  autofixBtn.disabled = safeFixable === 0;
  autofixBtn.innerHTML =
    safeFixable > 0
      ? `Auto-harden <span class="btn-count">${safeFixable}</span>`
      : "Auto-harden";
  undoBtn.hidden = state.previousCode === null;

  if (parseError) {
    bannerEl.hidden = false;
    bannerEl.className = "status-banner error";
    bannerEl.textContent = `Syntax warning: ${parseError}`;
  } else if (state.bannerMessage) {
    bannerEl.hidden = false;
    bannerEl.className = "status-banner success";
    bannerEl.textContent = state.bannerMessage;
  } else {
    bannerEl.hidden = true;
  }

  renderPresets();
  renderScoreCards(result);
  renderTabs(result);
  renderTabPanel(result);
  updateLineGutter();
}

// Event wiring
let debounceTimer: ReturnType<typeof setTimeout> | undefined;
editorEl.addEventListener("input", () => {
  state.code = editorEl.value;
  state.presetId = "custom";
  state.bannerMessage = null;
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(runScanAndRender, 80);
});

editorEl.addEventListener("scroll", () => {
  gutterEl.scrollTop = editorEl.scrollTop;
});

presetBarEl.addEventListener("click", (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-preset-id]");
  if (!btn) return;
  const preset = PLAYGROUND_PRESETS.find((p) => p.id === btn.dataset.presetId);
  if (!preset) return;
  state.presetId = preset.id;
  state.code = preset.code;
  state.stage = preset.stage;
  state.previousCode = null;
  state.bannerMessage = null;
  state.selectedLine = null;
  editorEl.value = state.code;
  stageSelectEl.value = state.stage;
  runScanAndRender();
});

stageSelectEl.addEventListener("change", () => {
  state.stage = stageSelectEl.value;
  state.bannerMessage = null;
  runScanAndRender();
});

rulePresetSelectEl.addEventListener("change", () => {
  state.rulePreset = rulePresetSelectEl.value as PresetName;
  state.bannerMessage = null;
  runScanAndRender();
});

autofixBtn.addEventListener("click", () => {
  if (!state.lastScan) return;
  const beforeScore = state.lastScan.summary.securityScore;
  const beforeSoc2 = state.lastScan.summary.compliance.soc2.scorePercent;
  const { code: patched, fixResult } = runBrowserAutofix(state.code, state.lastScan);
  if (fixResult.totalFixesApplied === 0) return;

  state.previousCode = state.code;
  state.code = patched;
  editorEl.value = patched;

  const after = runBrowserScan(state.code, {
    stage: state.stage,
    preset: state.rulePreset,
  }).result;
  state.bannerMessage = `Auto-hardened ${fixResult.totalFixesApplied} finding(s) — Security Score ${beforeScore} → ${after.summary.securityScore}/100 · SOC 2 ${beforeSoc2}% → ${after.summary.compliance.soc2.scorePercent}%`;
  runScanAndRender();
});

undoBtn.addEventListener("click", () => {
  if (state.previousCode === null) return;
  state.code = state.previousCode;
  state.previousCode = null;
  state.bannerMessage = "Reverted last auto-harden / suppression change.";
  editorEl.value = state.code;
  runScanAndRender();
});

resetBtn.addEventListener("click", () => {
  const active =
    PLAYGROUND_PRESETS.find((p) => p.id === state.presetId) ?? PLAYGROUND_PRESETS[0]!;
  state.presetId = active.id;
  state.code = active.code;
  state.stage = active.stage;
  state.previousCode = null;
  state.bannerMessage = null;
  editorEl.value = state.code;
  stageSelectEl.value = state.stage;
  runScanAndRender();
});

shareBtn.addEventListener("click", async () => {
  const hash = encodeShareHash(state.code, state.stage, state.rulePreset);
  window.history.replaceState(null, "", hash);
  await navigator.clipboard.writeText(window.location.href);
  shareBtn.textContent = "Copied";
  setTimeout(() => {
    shareBtn.textContent = "Copy link";
  }, 1500);
});

tabBarEl.addEventListener("click", (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-tab]");
  if (!btn || !state.lastScan) return;
  state.activeTab = btn.dataset.tab as ActiveTab;
  renderTabs(state.lastScan);
  renderTabPanel(state.lastScan);
});

tabPanelEl.addEventListener("click", (e) => {
  const target = e.target as HTMLElement;
  const jumpBtn = target.closest<HTMLButtonElement>("[data-jump-line]");
  if (jumpBtn) {
    jumpToLine(Number(jumpBtn.dataset.jumpLine));
    return;
  }
  const suppressBtn = target.closest<HTMLButtonElement>("[data-suppress-idx]");
  if (suppressBtn && state.lastScan) {
    const f = state.lastScan.activeFindings[Number(suppressBtn.dataset.suppressIdx)];
    if (f) insertSuppression(f);
    return;
  }
  const exportBtn = target.closest<HTMLButtonElement>("[data-export-format]");
  if (exportBtn && state.lastScan) {
    state.exportFormat = exportBtn.dataset.exportFormat as ExportFormat;
    renderTabPanel(state.lastScan);
  }
});

// Boot
editorEl.value = state.code;
stageSelectEl.value = state.stage;
rulePresetSelectEl.value = state.rulePreset;
runScanAndRender();
