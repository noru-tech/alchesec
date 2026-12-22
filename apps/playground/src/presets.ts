export interface PlaygroundPreset {
  id: string;
  label: string;
  badge: string;
  stage: string;
  code: string;
}

export const PLAYGROUND_PRESETS: PlaygroundPreset[] = [
  {
    id: "cloudflare-v2",
    label: "Cloudflare SaaS (v2)",
    badge: "Vulnerable",
    stage: "prod",
    code: `import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

// Try clicking "Auto-Harden (--fix)" to fix safe findings in place!
export const Uploads = Cloudflare.R2.Bucket("Uploads", {
  publicAccess: true,
  cors: [{ allowedOrigins: ["*"], allowedMethods: ["GET", "PUT", "DELETE"] }],
});

export const PrimaryDb = Cloudflare.D1.Database("PrimaryDb", {});

export const AdminAccess = Cloudflare.Access.Policy("AdminAccess", {
  include: [{ everyone: true }],
});

export const ApiDns = Cloudflare.DNS.Record("ApiDns", {
  type: "A",
  proxied: false,
});

export default Alchemy.Stack(
  "saas-api",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    const api = yield* Cloudflare.Worker(
      "AuthGateway",
      {
        domains: ["api.example.com"],
        env: {
          STRIPE_SECRET_KEY: "hardcoded_prod_secret_value_do_not_commit",
          JWT_SECRET: process.env.JWT_SECRET,
        },
      },
      Effect.gen(function* () {
        const bucket = yield* Cloudflare.R2.ReadWriteBucket(Uploads);
        return {
          fetch: Effect.gen(function* () {
            // Only reads from R2 — yet ReadWriteBucketBinding was granted!
            const obj = yield* bucket.get("public-readme.txt");
            return new Response(obj ? "<html>ok</html>" : "missing", {
              headers: {
                "Content-Type": "text/html",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
              },
            });
          }),
        };
      }).pipe(Effect.provide(Cloudflare.R2.ReadWriteBucketBinding)),
    );

    return { url: api.url };
  }),
);
`,
  },
  {
    id: "aws-gcp-v2",
    label: "AWS + GCP Multi-Cloud (v2)",
    badge: "Vulnerable",
    stage: "prod",
    code: `import * as Alchemy from "alchemy";
import * as AWS from "@alchemy.run/aws";
import * as GCP from "@alchemy.run/gcp";
import * as Docker from "@alchemy.run/docker";
import * as Effect from "effect/Effect";

export default Alchemy.Stack(
  "ai-platform",
  { stage: "prod" },
  Effect.gen(function* () {
    const dataLake = yield* AWS.S3.Bucket("DataLake", {});

    const broadPolicy = yield* AWS.IAM.Policy("BroadPolicy", {
      policy: {
        Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }],
      },
    });

    const publicLambda = yield* AWS.Lambda.Function("PublicApi", {
      authType: "NONE",
    });

    const dbSg = yield* AWS.VPC.SecurityGroup("DbSecurityGroup", {
      ingress: [{ fromPort: 5432, toPort: 5432, cidrBlocks: ["0.0.0.0/0"] }],
    });

    const prodDb = yield* AWS.RDS.Instance("ProdPostgres", {
      publiclyAccessible: true,
      storageEncrypted: false,
      backupRetentionPeriod: 1,
    });

    const gcsBucket = yield* GCP.Storage.Bucket("ModelArtifacts", {});

    const gcpIam = yield* GCP.IAM.Binding("PublicBucketViewer", {
      role: "roles/editor",
      members: ["allUsers"],
    });

    const gcpSql = yield* GCP.SQL.Instance("AnalyticsSql", {
      authorizedNetworks: ["0.0.0.0/0"],
      requireSsl: false,
    });

    const sidecar = yield* Docker.Container("Sidecar", {
      image: "redis:latest",
    });

    return { dataLake, broadPolicy, publicLambda, dbSg, prodDb, gcsBucket, gcpIam, gcpSql, sidecar };
  }),
);
`,
  },
  {
    id: "alchemy-v1",
    label: "Alchemy v1 Stack",
    badge: "Legacy v1",
    stage: "prod",
    code: `import alchemy from "alchemy";
import { R2Bucket, D1Database, Worker } from "alchemy/cloudflare";

const app = await alchemy("legacy-app", { stage: "prod" });

const uploads = await R2Bucket("customer-uploads", {
  publicAccess: true,
});

const db = await D1Database("app-db", {});

export const api = await Worker("public-api", {
  domains: ["app.example.com"],
  bindings: {
    UPLOADS: uploads,
    DB: db,
    DATABASE_URL: process.env.DATABASE_URL,
  },
});

await app.finalize();
`,
  },
  {
    id: "hardened",
    label: "Hardened Production (100%)",
    badge: "SOC 2 Pass",
    stage: "prod",
    code: `import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";

export const Uploads = Cloudflare.R2.Bucket("Uploads", {
  publicAccess: false,
  removalPolicy: "retain",
});

export const PrimaryDb = Cloudflare.D1.Database("PrimaryDb", {
  deletionProtection: true,
  removalPolicy: "retain",
});

export default Alchemy.Stack(
  "hardened-saas",
  {
    stage: "prod",
    providers: Cloudflare.providers(),
    state: Cloudflare.state(),
    encryption: StateEncryption,
  },
  Effect.gen(function* () {
    const api = yield* Cloudflare.Worker(
      "Api",
      {
        domains: ["api.example.com"],
        url: false,
        compatibilityDate: "2025-10-01",
        observability: { enabled: true },
        env: {
          STRIPE_SECRET_KEY: Config.Redacted("STRIPE_SECRET_KEY"),
        },
      },
      Effect.gen(function* () {
        const bucket = yield* Cloudflare.R2.ReadOnlyBucket(Uploads);
        return {
          fetch: Effect.gen(function* () {
            yield* requireAuth();
            const obj = yield* bucket.get("invoice.pdf");
            return new Response(obj ? "ok" : "missing");
          }),
        };
      }).pipe(Effect.provide(Cloudflare.R2.ReadOnlyBucketBinding)),
    );

    return { url: api.url };
  }),
);
`,
  },
];
