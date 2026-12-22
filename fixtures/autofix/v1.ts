// The Alchemy v1 counterpart of v2.ts.
import alchemy from "alchemy";
import { D1Database, R2Bucket, Worker } from "alchemy/cloudflare";

const app = await alchemy("autofix-v1", { stage: "prod" });

export const database = await D1Database("database", {});
export const uploads = await R2Bucket("uploads", {});
export const api = await Worker("api", {
  entrypoint: "./worker.ts",
  domains: ["api.example.com"],
  bindings: { API_TOKEN: process.env.API_TOKEN! },
  // `env` only accepts strings, so this one must be reported without a fix.
  env: { SESSION_SECRET: process.env.SESSION_SECRET! },
});

await app.finalize();
