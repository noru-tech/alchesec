import type {
  AlchemyGraph,
  PrivilegeLevel,
  PropertyValue,
  ResourceNode,
} from "@alchesec/core/browser";

const IMPERSONATION_ROLES = new Set([
  "roles/iam.serviceaccounttokencreator",
  "roles/iam.serviceaccountuser",
  "roles/iam.serviceaccountadmin",
  "roles/iam.serviceaccountkeyadmin",
  "roles/iam.workloadidentityuser",
  "roles/iam.securityadmin",
  "roles/resourcemanager.projectiamadmin",
]);

const PROJECT_TAKEOVER_ROLES = new Set([
  "roles/iam.serviceaccountadmin",
  "roles/iam.serviceaccounttokencreator",
  "roles/iam.serviceaccountkeyadmin",
  "roles/iam.workloadidentityuser",
  "roles/iam.securityadmin",
  "roles/resourcemanager.projectiamadmin",
]);

function strProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): string | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "string") return p.value;
    if (p?.kind === "reference" && typeof p.value === "string") return p.value;
    if (p?.raw && typeof p.raw === "string") {
      const stripped = p.raw.replace(/^["'`]|["'`]$/g, "");
      if (stripped.length > 0) return stripped;
    }
  }
  return undefined;
}

function boolProp(
  props: Record<string, PropertyValue>,
  ...keys: string[]
): boolean | undefined {
  for (const key of keys) {
    const p = props[key];
    if (p?.kind === "literal" && typeof p.value === "boolean") return p.value;
  }
  return undefined;
}

function normalizeKey(value: string): string {
  return value
    .toLowerCase()
    .replace(/^serviceaccount:/, "")
    .replace(/@.*$/, "")
    .replace(/[^a-z0-9]/g, "");
}

function classifyGcpRolePrivilege(role: string): PrivilegeLevel {
  const r = role.toLowerCase();
  if (
    r.includes("admin") ||
    r.includes("owner") ||
    r.includes("tokencreator") ||
    r.includes("workloadidentityuser") ||
    r.includes("serviceaccountuser")
  ) {
    return "admin";
  }
  if (r.includes("editor") || r.includes("writer") || r.includes("creator") || r.includes("developer")) {
    return "read-write";
  }
  if (r.includes("invoker")) return "invoke";
  if (r.includes("viewer") || r.includes("reader") || r.includes("accessor") || r.includes("client")) {
    return "read";
  }
  return "unknown";
}

function mergeCompanionSettings(graph: AlchemyGraph): void {
  const buckets = graph.resources.filter((r) => r.resourceType === "gcp:gcs:bucket");
  const bucketSettings = graph.resources.filter(
    (r) => r.resourceType === "gcp:gcs:bucket-settings",
  );

  for (const settingsRes of bucketSettings) {
    const targetPrefix = normalizeKey(settingsRes.id.replace(/settings$/i, ""));
    const targetBucketName = strProp(settingsRes.properties, "bucket", "bucketName");
    const target = buckets.find((b) => {
      if (normalizeKey(b.id) === targetPrefix) return true;
      const bName = strProp(b.properties, "bucketName", "name");
      if (bName && targetBucketName && normalizeKey(bName) === normalizeKey(targetBucketName)) {
        return true;
      }
      return buckets.length === 1 && bucketSettings.length === 1;
    });
    if (!target) continue;

    for (const [key, val] of Object.entries(settingsRes.properties)) {
      if (key === "bucket" || key === "bucketName") continue;
      if (target.properties[key] === undefined) {
        target.properties[key] = val;
      }
    }
  }

  const sqlInstances = graph.resources.filter((r) => r.resourceType === "gcp:sql:instance");
  const sqlSettings = graph.resources.filter(
    (r) => r.resourceType === "gcp:sql:instance-settings",
  );

  for (const settingsRes of sqlSettings) {
    const targetPrefix = normalizeKey(settingsRes.id.replace(/settings$/i, ""));
    const targetInstName = strProp(settingsRes.properties, "instance", "instanceName");
    const target = sqlInstances.find((inst) => {
      if (normalizeKey(inst.id) === targetPrefix) return true;
      const iName = strProp(inst.properties, "instanceName", "name");
      if (iName && targetInstName && normalizeKey(iName) === normalizeKey(targetInstName)) {
        return true;
      }
      return sqlInstances.length === 1;
    });
    if (!target) continue;

    for (const [key, val] of Object.entries(settingsRes.properties)) {
      if (key === "instance" || key === "instanceName") continue;
      if (target.properties[key] === undefined) {
        target.properties[key] = val;
      }
    }
  }
}

function propagateStackRemovalPolicy(graph: AlchemyGraph): void {
  const defaultPolicy = graph.stacks.find((s) => s.defaultRemovalPolicy)?.defaultRemovalPolicy;
  if (!defaultPolicy || defaultPolicy === "destroy") return;

  for (const res of graph.resources) {
    if (!res.isStateful) continue;
    if (!res.properties.removalPolicy) {
      res.properties.removalPolicy = {
        kind: "literal",
        value: defaultPolicy,
        raw: `stack:${defaultPolicy}`,
      };
    }
  }
}

function matchServiceAccount(
  rawRef: string | undefined,
  serviceAccounts: ResourceNode[],
): ResourceNode | undefined {
  if (!rawRef) return undefined;
  const cleaned = rawRef
    .replace(/interpolate`/g, "")
    .replace(/`/g, "")
    .replace(/\$\{([^}]+)\}/g, "$1")
    .trim();

  // Direct account key reference like `accounts.app.email` or `accounts["app"].email` or `accounts[key].email`
  const keyMatch = /accounts(?:\.([A-Za-z0-9_]+)|\[["']([A-Za-z0-9_]+)["']\])/.exec(cleaned);
  if (keyMatch) {
    const key = normalizeKey(keyMatch[1] ?? keyMatch[2] ?? "");
    const byKey = serviceAccounts.find(
      (sa) =>
        normalizeKey(sa.id) === key ||
        normalizeKey(sa.id.replace(/^account/i, "")) === key ||
        normalizeKey(strProp(sa.properties, "accountId") ?? "") === key,
    );
    if (byKey) return byKey;
  }

  const norm = normalizeKey(cleaned);
  if (!norm) return undefined;

  return serviceAccounts.find((sa) => {
    const saId = normalizeKey(sa.id);
    const saShort = normalizeKey(sa.id.replace(/^account/i, ""));
    const accountId = normalizeKey(strProp(sa.properties, "accountId") ?? "");
    return (
      saId === norm ||
      saShort === norm ||
      (accountId.length > 0 && (accountId === norm || norm.includes(accountId)))
    );
  });
}

function isDeployOrPrivilegedSa(sa: ResourceNode): boolean {
  const id = `${sa.id} ${strProp(sa.properties, "accountId", "displayName", "description") ?? ""}`.toLowerCase();
  return /(deploy|infra[-_]?deploy|admin|release|ci[-_]?deploy)/.test(id);
}

function buildGcpResourceGraph(graph: AlchemyGraph): void {
  const serviceAccounts = graph.resources.filter(
    (r) => r.resourceType === "gcp:iam:service-account",
  );
  const runServices = graph.resources.filter(
    (r) => r.resourceType === "gcp:cloudrun:service",
  );
  const runJobs = graph.resources.filter(
    (r) => r.resourceType === "gcp:cloudrun:job",
  );
  const backendServices = graph.resources.filter(
    (r) => r.resourceType === "gcp:compute:backend-service",
  );
  const buckets = graph.resources.filter((r) => r.resourceType === "gcp:gcs:bucket");
  const secrets = graph.resources.filter(
    (r) => r.resourceType === "gcp:secretmanager:secret",
  );
  const sqlInstances = graph.resources.filter(
    (r) => r.resourceType === "gcp:sql:instance",
  );
  const iamBindings = graph.resources.filter(
    (r) => r.resourceType === "gcp:iam:binding",
  );

  const edgeKeys = new Set(
    graph.bindings.map(
      (b) => `${b.fromResourceId}->${b.toResourceId}:${b.bindingSymbol ?? ""}`,
    ),
  );
  const addEdge = (
    fromResourceId: string,
    toResourceId: string,
    grantedPrivilege: PrivilegeLevel,
    bindingSymbol?: string,
    hasAuthGuard?: boolean,
    source?: ResourceNode["source"],
  ) => {
    if (fromResourceId === toResourceId) return;
    const key = `${fromResourceId}->${toResourceId}:${bindingSymbol ?? ""}`;
    if (edgeKeys.has(key)) return;
    edgeKeys.add(key);
    graph.bindings.push({
      fromResourceId,
      toResourceId,
      grantedPrivilege,
      bindingSymbol,
      hasAuthGuard,
      source,
    });
  };

  // 1. BackendService -> Cloud Run service (detect IAP guard!)
  for (const backend of backendServices) {
    const iapEnabled = boolProp(backend.properties, "iapEnabled") === true;
    const backendNorm = normalizeKey(
      backend.id.replace(/^(platform|serverless)?backend(service)?/i, ""),
    );
    const serviceRef = strProp(backend.properties, "serviceName", "serviceId", "name", "neg", "group");
    const targetRun = runServices.find((svc) => {
      const svcId = normalizeKey(strProp(svc.properties, "serviceId", "name") ?? "");
      const svcLogical = normalizeKey(svc.id.replace(/^service/i, ""));
      if (svcId && (backendNorm.includes(svcId) || (serviceRef && normalizeKey(serviceRef).includes(svcId)))) {
        return true;
      }
      return svcLogical.length > 0 && backendNorm === svcLogical;
    });
    if (targetRun) {
      addEdge(
        backend.id,
        targetRun.id,
        "invoke",
        iapEnabled ? "backend-service(iap)" : "backend-service",
        iapEnabled,
        backend.source,
      );
      if (iapEnabled) {
        targetRun.handlerSignals = {
          ...(targetRun.handlerSignals ?? {}),
          hasAuthGuard: true,
        };
      }
    }
  }

  // 2. Cloud Run services & jobs -> Service Accounts (+ mark internal-only services non-public!)
  for (const workload of [...runServices, ...runJobs]) {
    const ingress = strProp(workload.properties, "ingress");
    if (
      workload.resourceType === "gcp:cloudrun:service" &&
      ingress === "INGRESS_TRAFFIC_INTERNAL_ONLY"
    ) {
      workload.isPublicEntrypoint = false;
    }
    const iapInvoker =
      boolProp(workload.properties, "iapEnabled") === true ||
      iamBindings.some((b) => {
        const kind = strProp(b.properties, "kind");
        const member = strProp(b.properties, "member") ?? "";
        const bNorm = normalizeKey(b.id);
        const wNorm = normalizeKey(workload.id);
        return (
          kind === "run.service" &&
          member.includes("gcp-sa-iap") &&
          bNorm.includes(wNorm)
        );
      });
    if (iapInvoker) {
      workload.handlerSignals = {
        ...(workload.handlerSignals ?? {}),
        hasAuthGuard: true,
      };
    }

    const templateObj = workload.properties.template;
    const saRef =
      templateObj?.kind === "object" && templateObj.properties
        ? strProp(templateObj.properties, "serviceAccount", "serviceAccountEmail")
        : strProp(workload.properties, "serviceAccount", "serviceAccountEmail");
    const sa = matchServiceAccount(saRef, serviceAccounts);
    if (sa) {
      addEdge(workload.id, sa.id, "invoke", "serviceAccount", iapInvoker, workload.source);
    }
  }

  // 3. IAM.Member bindings -> Buckets, Secrets, Cloud Run, SQL, and SA impersonation!
  const deployAccounts = serviceAccounts.filter(isDeployOrPrivilegedSa);

  for (const binding of iamBindings) {
    const kind = strProp(binding.properties, "kind")?.toLowerCase() ?? "";
    const role = strProp(binding.properties, "role") ?? "";
    const member = strProp(binding.properties, "member") ?? "";
    const targetName = strProp(binding.properties, "name") ?? "";
    const priv = classifyGcpRolePrivilege(role);
    const actorSa = matchServiceAccount(member, serviceAccounts);

    if (kind === "storage.bucket" && actorSa) {
      // Never map out-of-stack Alchemy state buckets onto declared application buckets
      if (/statebucket/i.test(binding.id) || /statebucket/i.test(targetName)) {
        continue;
      }
      const bucket = buckets.find((b) => {
        const literalBName =
          b.properties.bucketName?.kind === "literal" && typeof b.properties.bucketName.value === "string"
            ? b.properties.bucketName.value
            : b.properties.name?.kind === "literal" && typeof b.properties.name.value === "string"
              ? b.properties.name.value
              : undefined;
        const normB = normalizeKey(b.id);
        const normTarget = normalizeKey(targetName);
        return (
          (literalBName && normTarget.length > 0 && normTarget.includes(normalizeKey(literalBName))) ||
          (normB.length > 0 && normalizeKey(binding.id).startsWith(normB))
        );
      });
      if (bucket) {
        addEdge(actorSa.id, bucket.id, priv, role, false, binding.source);
      }
    } else if (kind === "secretmanager.secret" && actorSa) {
      const secret = secrets.find((s) => {
        const literalSId =
          s.properties.secretId?.kind === "literal" && typeof s.properties.secretId.value === "string"
            ? s.properties.secretId.value
            : undefined;
        const normS = normalizeKey(s.id);
        return (
          (literalSId && normalizeKey(targetName).includes(normalizeKey(literalSId))) ||
          (normS.length > 0 && normalizeKey(binding.id).startsWith(normS))
        );
      });
      if (secret) {
        addEdge(actorSa.id, secret.id, priv, role, false, binding.source);
      }
    } else if (kind === "run.service" && actorSa) {
      const svc = runServices.find((s) => {
        const sId = strProp(s.properties, "serviceId", "name") ?? "";
        return (
          (sId && normalizeKey(targetName).includes(normalizeKey(sId))) ||
          normalizeKey(binding.id).startsWith(normalizeKey(s.id))
        );
      });
      if (svc) {
        addEdge(actorSa.id, svc.id, priv, role, false, binding.source);
      }
    } else if (kind === "iam.serviceaccount" && actorSa) {
      let targetSa = matchServiceAccount(targetName, serviceAccounts);
      if (!targetSa) {
        // Fallback: match from logical ID like `AccountProvisionerRolesIamServiceAccountTokenCreatorApp`
        const bNorm = normalizeKey(binding.id.replace(/^account/i, ""));
        targetSa = serviceAccounts.find((sa) => {
          const short = normalizeKey(sa.id.replace(/^account/i, ""));
          return short.length > 0 && bNorm.startsWith(short);
        });
      }
      if (targetSa && IMPERSONATION_ROLES.has(role.toLowerCase())) {
        addEdge(actorSa.id, targetSa.id, "admin", role, false, binding.source);
      }
    } else if (kind === "project" && actorSa) {
      // Skip connector-project-scoped grants (separate GCP project!)
      const isSeparateConnectorProject = /connectorproject/i.test(binding.id) || /connectorproject/i.test(targetName);
      if (isSeparateConnectorProject) continue;

      const roleLower = role.toLowerCase();
      if (PROJECT_TAKEOVER_ROLES.has(roleLower)) {
        for (const privilegedSa of deployAccounts) {
          if (privilegedSa.id !== actorSa.id) {
            addEdge(
              actorSa.id,
              privilegedSa.id,
              "admin",
              `project:${role}`,
              false,
              binding.source,
            );
          }
        }
      }
      if (roleLower === "roles/secretmanager.secretaccessor" || roleLower === "roles/secretmanager.admin") {
        for (const sec of secrets) {
          addEdge(actorSa.id, sec.id, priv, `project:${role}`, false, binding.source);
        }
      }
      if (roleLower === "roles/cloudsql.client" || roleLower === "roles/cloudsql.admin") {
        for (const sql of sqlInstances) {
          addEdge(actorSa.id, sql.id, priv, `project:${role}`, false, binding.source);
        }
      }
    }
  }
}

const PERMISSIVE_ACCESS_POLICY_RE =
  /decision\s*:\s*["']bypass["']|everyone\s*:\s*(?:true|\{\s*\})|emailDomain\s*:\s*["']\*["']|email_domain\s*:\s*\{\s*domain\s*:\s*["']\*["']\s*\}/i;

function hasPermissiveAccessPolicyValue(val: PropertyValue | undefined): boolean {
  if (!val) return false;
  if (val.kind === "object" && val.properties) {
    const decision = val.properties.decision;
    if (
      decision?.kind === "literal" &&
      typeof decision.value === "string" &&
      decision.value.toLowerCase() === "bypass"
    ) {
      return true;
    }
    const everyone = val.properties.everyone;
    if (
      (everyone?.kind === "literal" && everyone.value === true) ||
      everyone?.kind === "object"
    ) {
      return true;
    }
    const emailDomain = val.properties.emailDomain ?? val.properties.email_domain;
    if (emailDomain?.kind === "literal" && emailDomain.value === "*") {
      return true;
    }
    if (
      emailDomain?.kind === "object" &&
      emailDomain.properties?.domain?.kind === "literal" &&
      emailDomain.properties.domain.value === "*"
    ) {
      return true;
    }
    for (const [k, v] of Object.entries(val.properties)) {
      if (k.toLowerCase() === "exclude") continue;
      if (hasPermissiveAccessPolicyValue(v)) return true;
    }
    return false;
  }
  if (val.kind === "array" && val.items) {
    return val.items.some((item) => hasPermissiveAccessPolicyValue(item));
  }
  return Boolean(val.raw && PERMISSIVE_ACCESS_POLICY_RE.test(val.raw));
}

function applyCloudflareAccessGuards(graph: AlchemyGraph): void {
  const accessAppsById = new Map<string, ResourceNode>();
  const accessPoliciesById = new Map<string, ResourceNode>();

  for (const res of graph.resources) {
    if (res.resourceType === "cloudflare:access:application") {
      accessAppsById.set(res.id.toLowerCase(), res);
    } else if (res.resourceType === "cloudflare:access:policy") {
      accessPoliciesById.set(res.id.toLowerCase(), res);
    }
  }

  const isPoliciesGuarded = (policies: PropertyValue | undefined): boolean => {
    if (!policies) return false;
    if (policies.kind === "literal") return false;
    if (policies.kind === "array") {
      if (!policies.items || policies.items.length === 0) return false;
      if (hasPermissiveAccessPolicyValue(policies)) return false;
      for (const item of policies.items) {
        if (item.kind === "reference" && typeof item.value === "string") {
          const policyRes = accessPoliciesById.get(item.value.toLowerCase());
          if (
            policyRes &&
            (hasPermissiveAccessPolicyValue(policyRes.properties.include) ||
              hasPermissiveAccessPolicyValue(policyRes.properties.rules) ||
              boolProp(policyRes.properties, "everyone") === true)
          ) {
            return false;
          }
        }
      }
      return true;
    }
    if (policies.kind === "reference") {
      if (policies.value === "undefined") return false;
      return !hasPermissiveAccessPolicyValue(policies);
    }
    if (policies.kind === "dynamic") {
      return Boolean(policies.raw?.trim()) && !hasPermissiveAccessPolicyValue(policies);
    }
    return false;
  };

  for (const res of graph.resources) {
    if (res.resourceType !== "cloudflare:worker") continue;
    if (res.handlerSignals?.hasAuthGuard) continue;

    const access = res.properties.access;
    if (!access || access.kind === "literal") continue;

    let guarded = false;
    if (access.kind === "object") {
      guarded = isPoliciesGuarded(access.properties?.policies);
    } else if (access.kind === "reference" && typeof access.value === "string" && access.value !== "undefined") {
      const appRes = accessAppsById.get(access.value.toLowerCase());
      if (appRes) {
        guarded =
          appRes.properties.policies !== undefined
            ? isPoliciesGuarded(appRes.properties.policies)
            : true;
      } else {
        guarded = true;
      }
    } else if (access.kind === "dynamic" && access.raw?.trim()) {
      guarded = !hasPermissiveAccessPolicyValue(access);
    }

    if (guarded) {
      res.handlerSignals = {
        ...res.handlerSignals,
        hasAuthGuard: true,
        authSource: "access",
        authReason: "Protected by Cloudflare Access (`access` prop)",
      };
    }
  }
}

export function postProcessAlchemyGraph(graph: AlchemyGraph): void {
  mergeCompanionSettings(graph);
  propagateStackRemovalPolicy(graph);
  applyCloudflareAccessGuards(graph);
  buildGcpResourceGraph(graph);
}
