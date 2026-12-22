// One resource per autofix, each written so that its rule reports a fixable finding.
// Must type-check before and after every fix: see scripts/verify-autofixes.ts.
import * as Alchemy from "alchemy";
import * as AWS from "@alchemy.run/aws";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as GCP from "@alchemy.run/gcp";
import * as Effect from "effect/Effect";
import * as HttpServerResponse from "effect/http/HttpServerResponse";

export const Database = Cloudflare.D1.Database("Database", {});
export const Uploads = Cloudflare.R2.Bucket("Uploads");
export const Dns = Cloudflare.DNS.Record("Dns", {
  zoneId: "0123456789abcdef",
  name: "api.example.com",
  type: "A",
  content: "192.0.2.1",
  proxied: false,
});

export const Site = Cloudflare.Worker("Site", {
  main: "./worker.ts",
  domain: "www.example.com",
  env: { SESSION_SECRET: process.env.SESSION_SECRET! },
});
export const Partial = Cloudflare.Worker("Partial", {
  main: "./worker.ts",
  domain: "app.example.com",
  workersDev: { enabled: true },
  compatibility: { flags: ["nodejs_compat"] },
  observability: { enabled: false },
});

export const Files = AWS.S3.Bucket("Files", {});
export const Suspended = AWS.S3.Bucket("Suspended", {
  versioning: "Suspended",
  publicAccessBlock: { blockPublicAcls: false },
});
export const Table = AWS.DynamoDB.Table("Table", { partitionKey: "id", attributes: { id: "S" } });
export const Jobs = AWS.SQS.Queue("Jobs", { sqsManagedSseEnabled: false });
export const Handler = AWS.Lambda.Function("Handler", { main: "./handler.ts" });

export const Objects = GCP.Storage.Bucket("Objects", { location: "EU" });
export const Documents = GCP.Firestore.Database("Documents", { location: "eur3" });

export default Alchemy.Stack(
  "autofix",
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    yield* Cloudflare.Worker(
      "Reader",
      { main: "./reader.ts" },
      Effect.gen(function* () {
        const bucket = yield* Cloudflare.R2.ReadWriteBucket(Uploads);
        return {
          fetch: Effect.gen(function* () {
            yield* bucket.get("readme.txt");
            return HttpServerResponse.text("ok");
          }).pipe(Effect.orDie),
        };
      }).pipe(Effect.provide(Cloudflare.R2.ReadWriteBucketBinding)),
    );
  }),
);
