import {
  analyzeAlchemyProject,
  analyzeAlchemySnippet,
} from "@alchesec/analyzer-ast";
import {
  computeStateVsAstDiff,
  enrichGraphWithState,
} from "@alchesec/analyzer-state";
import {
  applyAutofixes,
  evaluateRules,
  loadConfig,
  runFormalVerification,
  synthesizeFormalModels,
  type AuthenticatedEntrypointConfig,
  type FormalVerifyMode,
  type PresetName,
} from "@alchesec/core";
import { ALL_RULES, getRuleById } from "@alchesec/rules";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

export const MCP_TOOLS = [
  {
    name: "scan_alchemy_project",
    description:
      "Scan an Alchemy TypeScript IaC repository (v2 Effect-TS or v1) and .alchemy/state for security misconfigurations, over-privileged bindings, and SOC 2 / ISO 27001 compliance gaps.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute or relative directory path to scan." },
        deep: { type: "boolean", description: "Enable Tier 2 TypeScript compiler deep cross-file binding analysis." },
        preset: { type: "string", enum: ["default", "strict", "soc2", "iso27001"] },
        stage: { type: "string", description: "Target stage (e.g. prod, staging, dev)." },
      },
      required: ["path"],
    },
  },
  {
    name: "analyze_alchemy_snippet",
    description:
      "Analyze an Alchemy TypeScript snippet in memory before writing or deploying it. Ideal for AI coding agents hardening alchemy.run.ts on the fly.",
    inputSchema: {
      type: "object",
      properties: {
        code: { type: "string", description: "TypeScript source code of an Alchemy stack or handler." },
        stage: { type: "string", description: "Target stage (defaults to prod)." },
      },
      required: ["code"],
    },
  },
  {
    name: "explain_rule",
    description:
      "Return full details, SOC 2 / ISO 27001 / CWE mappings, and vulnerable vs hardened code examples for an Alchesec rule ID.",
    inputSchema: {
      type: "object",
      properties: {
        ruleId: { type: "string", description: "Rule ID such as ALC-SEC-001, CF-R2-001, AWS-S3-001, GCP-GCS-001." },
      },
      required: ["ruleId"],
    },
  },
  {
    name: "suggest_hardening_fix",
    description:
      "Compute safe, syntax-verified autofix patches (dry-run preview) for an Alchemy project or snippet.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Project path to compute hardening fixes for." },
      },
      required: ["path"],
    },
  },
  {
    name: "check_compliance_posture",
    description:
      "Compute SOC 2 and ISO/IEC 27001:2022 readiness scores and list failing controls for an Alchemy project.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Project directory path." },
        framework: { type: "string", enum: ["soc2", "iso27001", "both"] },
      },
      required: ["path"],
    },
  },
  {
    name: "verify_alchemy_stack",
    description:
      "Synthesize TLA-ts formal state-machine models (attack-path reachability, IAM privilege escalation, and deploy/rollback state-lock safety) from an Alchemy project or code snippet and run exhaustive model checking via optional `tla` peer.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Project directory path (either path or code is required)." },
        code: { type: "string", description: "Inline TypeScript source of an Alchemy stack (alternative to path)." },
        model: { type: "string", enum: ["attack-path", "iam-escalation", "lifecycle", "all"] },
        stage: { type: "string", description: "Target stage (defaults to stack stage or prod)." },
        authenticatedEntrypoints: {
          type: "array",
          items: { type: "string" },
          description: "Public entrypoint resource IDs that enforce authentication in application code outside the IaC directory.",
        },
        includeTlaSource: { type: "boolean", description: "Include generated .tla.ts source code in the response." },
      },
    },
  },
] as const;

export function handleMcpRequest(req: JsonRpcRequest): JsonRpcResponse | null {
  if (req.method === "notifications/initialized") {
    return null;
  }

  const id = req.id ?? null;

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "alchesec", version: "0.4.0" },
      },
    };
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (req.method === "tools/call") {
    const toolName = String(req.params?.name ?? "");
    const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

    try {
      const payload = executeTool(toolName, args);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: err instanceof Error ? err.message : "Tool execution failed",
            },
          ],
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

function executeTool(name: string, args: Record<string, unknown>): unknown {
  switch (name) {
    case "scan_alchemy_project": {
      const dir = String(args.path ?? ".");
      const deep = Boolean(args.deep);
      const graph = analyzeAlchemyProject(dir, { deep });
      enrichGraphWithState(graph);
      if (graph.stateContext.stateResources.length > 0) {
        graph.planDiff = computeStateVsAstDiff(graph, { stage: args.stage ? String(args.stage) : undefined });
      }
      const res = evaluateRules(graph, ALL_RULES, {
        deep,
        preset: args.preset as PresetName | undefined,
        stage: typeof args.stage === "string" ? args.stage : undefined,
      });
      return {
        alchemyVersion: res.graph.detectedVersion,
        summary: res.summary,
        findings: res.activeFindings.map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          resourceId: f.resourceId,
          message: f.message,
          remediation: f.remediation,
          compliance: f.compliance,
          line: f.span?.startLine,
          file: f.span?.filePath,
          hasAutofix: Boolean(f.fix),
        })),
      };
    }

    case "analyze_alchemy_snippet": {
      const code = String(args.code ?? "");
      const graph = analyzeAlchemySnippet(code);
      const res = evaluateRules(graph, ALL_RULES, {
        stage: typeof args.stage === "string" ? args.stage : "prod",
      });
      return {
        alchemyVersion: res.graph.detectedVersion,
        summary: res.summary,
        findings: res.activeFindings.map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          resourceId: f.resourceId,
          message: f.message,
          remediation: f.remediation,
          compliance: f.compliance,
          line: f.span?.startLine,
        })),
      };
    }

    case "explain_rule": {
      const ruleId = String(args.ruleId ?? "");
      const rule = getRuleById(ruleId);
      if (!rule) {
        throw new Error(`Unknown rule ID: "${ruleId}"`);
      }
      return {
        id: rule.id,
        title: rule.title,
        description: rule.description,
        severity: rule.severity,
        provider: rule.provider,
        compliance: rule.compliance,
        vulnerableExample: rule.vulnerableExample,
        hardenedExample: rule.hardenedExample,
      };
    }

    case "suggest_hardening_fix": {
      const dir = String(args.path ?? ".");
      const graph = analyzeAlchemyProject(dir, { deep: true });
      enrichGraphWithState(graph);
      const res = evaluateRules(graph, ALL_RULES, { deep: true });
      const dry = applyAutofixes(res.activeFindings, graph.fileContents, {
        dryRun: true,
        includeUnsafe: false,
      });
      return {
        totalFixesAvailable: dry.totalFixesApplied,
        files: dry.appliedFiles.map((f) => ({
          filePath: f.filePath,
          appliedCount: f.appliedCount,
          after: f.after,
        })),
      };
    }

    case "check_compliance_posture": {
      const dir = String(args.path ?? ".");
      const framework = String(args.framework ?? "both");
      const graph = analyzeAlchemyProject(dir, { deep: true });
      enrichGraphWithState(graph);
      const res = evaluateRules(graph, ALL_RULES, { deep: true });
      if (framework === "soc2") return res.summary.compliance.soc2;
      if (framework === "iso27001") return res.summary.compliance.iso27001;
      return res.summary.compliance;
    }

    case "verify_alchemy_stack": {
      const stage = typeof args.stage === "string" ? args.stage : undefined;
      const graph =
        typeof args.code === "string" && args.code.trim().length > 0
          ? analyzeAlchemySnippet(args.code)
          : (() => {
              const g = analyzeAlchemyProject(String(args.path ?? "."), {
                deep: true,
                stage,
              });
              enrichGraphWithState(g);
              return g;
            })();
      const mode = (args.model as FormalVerifyMode | undefined) ?? "all";
      const authenticatedEntrypoints = Array.isArray(args.authenticatedEntrypoints)
        ? (args.authenticatedEntrypoints.filter((v): v is string => typeof v === "string") as AuthenticatedEntrypointConfig[])
        : undefined;
      const models = synthesizeFormalModels(graph, {
        mode,
        stage,
        authenticatedEntrypoints,
      });
      return {
        synthesizedOnly: true,
        models: models.map((m) => ({
          kind: m.kind,
          fileName: m.fileName,
          stage: m.stage,
          modeledResources: m.modeledResources.length,
          invariants: Object.keys(m.invariants),
          assumptions: m.assumptions,
          ...(args.includeTlaSource ? { tlaTsSource: m.tlaTsSource } : {}),
        })),
      };
    }

    default:
      throw new Error(`Unknown MCP tool: "${name}"`);
  }
}

export async function handleMcpRequestAsync(
  req: JsonRpcRequest,
): Promise<JsonRpcResponse | null> {
  if (
    req.method === "tools/call" &&
    String(req.params?.name ?? "") === "verify_alchemy_stack"
  ) {
    const id = req.id ?? null;
    const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
    try {
      const isCode = typeof args.code === "string" && args.code.trim().length > 0;
      const projectPath = String(args.path ?? ".");
      const fileConfig = isCode ? {} : await loadConfig(projectPath);
      const stage =
        typeof args.stage === "string" ? args.stage : fileConfig.stage;
      const graph = isCode
        ? analyzeAlchemySnippet(String(args.code))
        : (() => {
            const g = analyzeAlchemyProject(projectPath, {
              ...fileConfig,
              deep: true,
              stage,
            });
            enrichGraphWithState(g);
            return g;
          })();
      const mode = (args.model as FormalVerifyMode | undefined) ?? "all";
      const argAuth = Array.isArray(args.authenticatedEntrypoints)
        ? args.authenticatedEntrypoints.filter(
            (v): v is string => typeof v === "string",
          )
        : [];
      const authenticatedEntrypoints: AuthenticatedEntrypointConfig[] | undefined =
        [...(fileConfig.authenticatedEntrypoints ?? []), ...argAuth].length > 0
          ? [...(fileConfig.authenticatedEntrypoints ?? []), ...argAuth]
          : undefined;
      const report = await runFormalVerification(graph, {
        mode,
        stage,
        authenticatedEntrypoints,
      });
      const includeSource = Boolean(args.includeTlaSource);
      const payload = {
        tlaAvailable: report.tlaAvailable,
        stage: report.stage,
        allProved: report.allProved,
        totalViolations: report.totalViolations,
        totalDistinctStates: report.totalDistinctStates,
        durationMs: report.durationMs,
        models: report.models.map((m) => ({
          kind: m.kind,
          fileName: m.fileName,
          status: m.status,
          distinctStates: m.distinctStates,
          depth: m.depth,
          violatedInvariant: m.violatedInvariantName,
          remediation: m.violatedInvariant?.remediation,
          trace: m.trace.map((step) => ({
            step: step.stepNumber,
            action: step.action ?? "Initial",
            summary: step.actionMeta?.summary,
            filePath: step.actionMeta?.filePath,
            line: step.actionMeta?.line,
            state: step.state,
          })),
          assumptions: m.model.assumptions,
          ...(includeSource ? { tlaTsSource: m.model.tlaTsSource } : {}),
        })),
      };
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [
            {
              type: "text",
              text: err instanceof Error ? err.message : "Formal verification failed",
            },
          ],
        },
      };
    }
  }

  return handleMcpRequest(req);
}

export async function startMcpStdioServer(): Promise<void> {
  process.stdin.setEncoding("utf8");
  let buffer = "";

  for await (const chunk of process.stdin) {
    buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    let newlineIdx = buffer.indexOf("\n");
    while (newlineIdx !== -1) {
      const line = buffer.slice(0, newlineIdx).trim();
      buffer = buffer.slice(newlineIdx + 1);
      if (line.length > 0) {
        try {
          const req = JSON.parse(line) as JsonRpcRequest;
          const resp = await handleMcpRequestAsync(req);
          if (resp) {
            process.stdout.write(`${JSON.stringify(resp)}\n`);
          }
        } catch (err) {
          const errorResp: JsonRpcResponse = {
            jsonrpc: "2.0",
            id: null,
            error: {
              code: -32700,
              message: err instanceof Error ? err.message : "Parse error",
            },
          };
          process.stdout.write(`${JSON.stringify(errorResp)}\n`);
        }
      }
      newlineIdx = buffer.indexOf("\n");
    }
  }
}
