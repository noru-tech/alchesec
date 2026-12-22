import { describe, expect, test } from "bun:test";
import { Alchesec, definePolicy, PolicyViolationError, presets } from "@alchesec/policy";

describe("@alchesec/policy Effect-compatible guardrails", () => {
  test("throws tagged PolicyViolationError for insecure resources in prod", () => {
    const requireOwner = definePolicy({
      id: "ORG-TAG-001",
      severity: "high",
      title: "Owner tag required",
      check: (res) => (!res.properties.owner ? { message: `Missing owner on ${res.id}` } : undefined),
    });

    const insecureStack = {
      resources: [
        {
          id: "CustomerData",
          provider: "aws" as const,
          resourceType: "aws:s3:bucket",
          properties: {},
        },
      ],
    };

    let caught: unknown;
    try {
      Alchesec.guard(insecureStack, {
        stage: "prod",
        presets: [presets.aws],
        customPolicies: [requireOwner],
        failOn: "high",
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(PolicyViolationError);
    const pve = caught as PolicyViolationError;
    expect(pve._tag).toBe("PolicyViolationError");
    const ids = new Set(pve.findings.map((f) => f.ruleId));
    expect(ids.has("AWS-S3-001")).toBe(true);
    expect(ids.has("ORG-TAG-001")).toBe(true);
  });

  test("passes cleanly for hardened resources or non-matching stageFilter", () => {
    const hardenedStack = {
      resources: [
        {
          id: "CustomerData",
          provider: "aws" as const,
          resourceType: "aws:s3:bucket",
          properties: {
            publicAccessBlock: {
              blockPublicAcls: true,
              blockPublicPolicy: true,
              ignorePublicAcls: true,
              restrictPublicBuckets: true,
            },
            encryption: { algorithm: "AES256" },
            versioning: true,
            enforceSSL: true,
            removalPolicy: "retain",
          },
        },
      ],
    };

    expect(() =>
      Alchesec.guard(hardenedStack, { stage: "prod", presets: [presets.aws], failOn: "high" }),
    ).not.toThrow();

    expect(() =>
      Alchesec.guard(
        {
          resources: [
            { id: "Scratch", provider: "aws", resourceType: "aws:s3:bucket", properties: {} },
          ],
        },
        { stage: "dev", stageFilter: ["prod"] },
      ),
    ).not.toThrow();
  });

  test("rejects an unrecognized failOn instead of silently passing the guard", () => {
    const stack = {
      resources: [
        { id: "Open", provider: "aws", resourceType: "aws:s3:bucket", properties: {} } as const,
      ],
    };
    const guard = (failOn: string) => () => Alchesec.guard(stack, { failOn: failOn as "high" });
    expect(guard("hihg")).toThrow("Expected one of: critical");
    expect(guard("HIGH")).toThrow(PolicyViolationError);
  });
});

describe("Alchesec.guard on a resolved Alchemy v2 stack", () => {
  // Mirrors alchemy@2.0.0-beta.88: a resource is a proxy on which any unknown property,
  // `toJSON` included, reads as an Output (itself a function proxy).
  const output = (): unknown => new Proxy(() => {}, { get: () => output(), has: () => false });
  const resource = (Type: string, LogicalId: string, Props: object = {}, RemovalPolicy = "destroy") =>
    new Proxy(
      { Type, LogicalId, FQN: LogicalId, Props, RemovalPolicy, Namespace: undefined },
      { get: (target, key) => (key in target ? Reflect.get(target, key) : output()) },
    );
  class Redacted {
    get ["~effect/Redacted"]() { return {}; }
    toJSON() { return "<redacted>"; }
  }
  const stack = (stage: string, ...resources: ReturnType<typeof resource>[]) => ({
    name: "demo",
    stage,
    resources: Object.fromEntries(resources.map((r) => [r.FQN, r])),
    bindings: {},
  });
  const violations = (...args: Parameters<typeof Alchesec.guard>) => {
    try {
      Alchesec.guard(...args);
      return [];
    } catch (err) {
      if (!(err instanceof PolicyViolationError)) throw err;
      return err.findings.map((f) => `${f.ruleId} ${f.resourceId}`);
    }
  };

  test("blocks insecure resources and returns a clean stack unchanged", () => {
    const bad = stack("prod", resource("Cloudflare.R2.Bucket", "Assets", { publicAccess: true }));
    expect(violations(bad)).toContain("CF-R2-001 Assets");
    const good = stack("prod", resource("Cloudflare.Tunnel", "T"));
    expect(Alchesec.guard(good)).toBe(good);
  });

  test("honors the removal policy", () => {
    const db = (policy: string) => stack("prod", resource("Cloudflare.D1Database", "Db", {}, policy));
    expect(violations(db("destroy"))).toContain("CF-D1-001 Db");
    expect(violations(db("retain"))).toEqual([]);
  });

  test("uses the stack's stage unless one is given", () => {
    const db = resource("Cloudflare.D1Database", "Db");
    expect(violations(stack("dev", db))).toEqual([]);
    expect(violations(stack("dev", db), { stage: "prod" })).toContain("CF-D1-001 Db");
    expect(() => Alchesec.guard(stack("production", db))).toThrow('stage "production"');
  });

  test("tolerates outputs, resource references, secrets, and cycles in props", () => {
    const bucket = resource("Cloudflare.R2.Bucket", "Assets");
    const cyclic: Record<string, unknown> = { big: 1n };
    cyclic.self = cyclic;
    const worker = resource("Cloudflare.Worker", "Api", {
      compatibility: { date: "2026-01-01" },
      env: { NAME: output(), BUCKET: bucket, API_TOKEN: new Redacted(), cyclic, list: [output(), bucket] },
    });
    expect(violations(stack("prod", worker))).toEqual([]);
  });

  test("custom policies receive the logical ID, type, and props", () => {
    const seen: unknown[] = [];
    const spy = definePolicy({
      id: "ORG-1", severity: "high", title: "t",
      check: (r, ctx) => void seen.push([r.id, r.provider, r.resourceType, r.properties, ctx]),
    });
    const s = stack("prod", resource("AWS.RDS.DBInstance", "Pg", { engine: "postgres" }));
    violations(s, { presets: [], customPolicies: [spy] });
    expect(seen).toEqual([
      ["Pg", "aws", "aws:rds:dbinstance", { engine: "postgres" }, { stage: "prod", stackName: "demo" }],
    ]);
  });

  test("rejects a stack that was not resolved instead of passing it", () => {
    expect(() => Alchesec.guard({} as never)).toThrow("needs a resolved stack");
  });
});
