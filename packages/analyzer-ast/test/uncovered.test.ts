import { describe, expect, test } from "bun:test";
import { analyzeAlchemySnippet } from "@alchesec/analyzer-ast";
import { evaluateRules } from "@alchesec/core";
import { formatJson, formatMarkdownPrComment, formatNoruEvidence, formatPretty } from "@alchesec/reporters";
import { ALL_RULES } from "@alchesec/rules";

const uncovered = (code: string) =>
  (analyzeAlchemySnippet(code).uncoveredResources ?? []).map((r) => `${r.type} ${r.id}`);

const AWS = `import * as AWS from "@alchemy.run/aws";\n`;
const CF = `import * as Cloudflare from "@alchemy.run/cloudflare";\n`;

describe("uncovered resources", () => {
  test.each([
    ["namespace import", `${AWS}const v = AWS.EC2.Vpc("Net", {});`, ["AWS.EC2.Vpc Net"]],
    ["yielded inside a stack", `import * as Alchemy from "alchemy";\nimport * as Effect from "effect/Effect";\n${AWS}export default Alchemy.Stack("app", {}, Effect.gen(function* () { yield* AWS.EKS.Cluster("K8s", {}); }));`, ["AWS.EKS.Cluster K8s"]],
    ["named and aliased import", `import { EC2 as Net } from "@alchemy.run/aws";\nNet.Vpc("A", {});`, ["AWS.EC2.Vpc A"]],
    ["Alchemy v1", `import { Tunnel } from "alchemy/cloudflare";\nawait Tunnel("t", {});`, ["Cloudflare.Tunnel t"]],
    ["provider without a catalog", `import * as Azure from "@alchemy.run/azure";\nAzure.Storage.StorageAccount("S", {});`, ["Azure.Storage.StorageAccount S"]],
    ["named import from such a provider", `import { NeonProject } from "alchemy/neon";\nawait NeonProject("db", {});`, ["Neon.NeonProject db"]],
    ["computed ID", `${AWS}const f = (s) => AWS.EC2.Vpc(\`net-\${s}\`, {});`, ["AWS.EC2.Vpc net-s"]],
  ])("reports a resource: %s", (_name, code, expected) => {
    expect(uncovered(code)).toEqual(expected);
  });

  test.each([
    ["a covered type", `${CF}Cloudflare.R2.Bucket("B", {});`],
    ["a runtime binding taking a resource", `${AWS}const b = AWS.S3.Bucket("B", {});\nAWS.S3.GetObject(b);`],
    ["a lowercase helper", `${AWS}AWS.Region.of("us-east-1");\nAWS.state("x");`],
    ["a Worker capability binding", `${CF}Cloudflare.Images.Images("I");`],
    ["a module that is not a cloud provider", `import * as Domain from "@alchemy.run/domain";\nDomain.Event("Paid", {});`],
    ["an Alchemy v2 internal", `import * as Stack from "alchemy/Stack";\nStack.Thing("x");`],
    ["the same name from an unrelated package", `import * as AWS from "other";\nAWS.EC2.Vpc("Net", {});`],
  ])("ignores %s", (_name, code) => {
    expect(uncovered(code)).toEqual([]);
  });

  test("reports show what was not checked, without failing the scan", () => {
    const scan = (code: string) => evaluateRules(analyzeAlchemySnippet(code), ALL_RULES, {});
    const result = scan(`${AWS}AWS.EC2.Vpc("A", {});\nAWS.EC2.Vpc("B", {});\nAWS.EKS.Cluster("C", {});\nAWS.SQS.Queue("Q", {});`);
    const notice = "3 of 4 resources not checked (no rules for their type yet): AWS.EC2.Vpc ×2, AWS.EKS.Cluster";
    expect(formatPretty(result, { color: false })).toContain(notice);
    expect(formatMarkdownPrComment(result)).toContain(notice);
    expect(JSON.parse(formatJson(result)).uncoveredResources[0]).toMatchObject({ id: "A", type: "AWS.EC2.Vpc", source: { startLine: 2 } });
    expect(JSON.parse(formatNoruEvidence(result)).posture).toMatchObject({ resourcesEvaluated: 1, resourcesNotEvaluated: 3 });

    const only = scan(`${AWS}AWS.EC2.Vpc("A", {});`);
    expect(only.shouldFail).toBe(false);
    expect(formatPretty(scan(`${CF}Cloudflare.R2.Bucket("B", {});`), { color: false })).not.toContain("Coverage:");
  });
});
