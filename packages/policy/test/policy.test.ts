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
