import type { CloudProvider } from "@alchesec/core";

/**
 * Alchemy v2 resource types whose deletion or replacement destroys data. Matched exactly:
 * substring matching would also flag types like `AWS.EC2.RouteTable` or `AWS.RDS.DBSubnetGroup`.
 */
const STATEFUL_V2_TYPES = new Set(
  `
  AWS.Backup.BackupVault AWS.Cognito.UserPool AWS.DSQL.Cluster AWS.DocDB.DBCluster AWS.DocDB.DBInstance
  AWS.DocDBElastic.Cluster AWS.DynamoDB.Table AWS.EC2.Volume AWS.ECR.Repository AWS.EFS.FileSystem
  AWS.FSx.FileSystem AWS.Glacier.Vault AWS.Glue.Database AWS.Glue.Table AWS.KMS.Key AWS.Keyspaces.Keyspace
  AWS.Keyspaces.Table AWS.Kinesis.Stream AWS.MemoryDB.Cluster AWS.Neptune.DBCluster AWS.Neptune.DBInstance
  AWS.NeptuneGraph.Graph AWS.OpenSearch.Domain AWS.OpenSearchServerless.Collection AWS.RDS.DBCluster
  AWS.RDS.DBInstance AWS.Redshift.Cluster AWS.RedshiftServerless.Namespace AWS.S3.Bucket AWS.S3Files.FileSystem
  AWS.S3Tables.Table AWS.S3Tables.TableBucket AWS.S3Vectors.Index AWS.S3Vectors.VectorBucket AWS.SQS.Queue
  AWS.SecretsManager.Secret AWS.SimpleDB.Domain AWS.Timestream.Database AWS.Timestream.DbInstance
  AWS.Timestream.Table
  Cloudflare.Basin.Table Cloudflare.D1Database Cloudflare.KV.InstantNamespace Cloudflare.KV.Namespace
  Cloudflare.Queues.Queue Cloudflare.R2.Bucket Cloudflare.SecretsStore Cloudflare.SecretsStore.Secret
  Cloudflare.VectorizeIndex
  GCP.AlloyDB.Cluster GCP.AlloyDB.Instance GCP.ArtifactRegistry.Repository GCP.BackupDR.BackupVault
  GCP.BigQuery.Dataset GCP.BigQuery.Table GCP.Bigtable.Cluster GCP.Bigtable.Instance GCP.Bigtable.Table
  GCP.CloudTasks.Queue GCP.Compute.Disk GCP.Compute.RegionDisk GCP.Filestore.Instance GCP.Firestore.Database
  GCP.Healthcare.Dataset GCP.Healthcare.DatasetsDicomStore GCP.Healthcare.DatasetsFhirStore
  GCP.Healthcare.DatasetsHl7V2Store GCP.KMS.CryptoKey GCP.NetApp.Volume GCP.OracleDatabase.AutonomousDatabase
  GCP.PubSub.Topic GCP.SQL.Database GCP.SQL.Instance GCP.SecretManager.LocationsSecret GCP.SecretManager.Secret
  GCP.Spanner.Database GCP.Spanner.Instance GCP.Storage.Bucket
  `
    .trim()
    .split(/\s+/),
);

const V2_PROVIDERS: Record<string, CloudProvider> = {
  AWS: "aws",
  Cloudflare: "cloudflare",
  GCP: "gcp",
  Docker: "docker",
  Alchemy: "alchemy",
};

/** Classifies a type as recorded in state or plan output: v2 (`AWS.S3.Bucket`) or v1 (`cloudflare::Worker`). */
export function classifyResourceType(type: string): {
  provider: CloudProvider;
  isStateful: boolean;
} {
  const v2Provider = type.includes(".") ? V2_PROVIDERS[type.split(".")[0]!] : undefined;
  if (v2Provider) return { provider: v2Provider, isStateful: STATEFUL_V2_TYPES.has(type) };

  const isStateful =
    /(bucket|database|d1|r2|kv|s3|dynamo|rds|firestore|sql|storage|queue|pubsub|table)/i.test(type);
  if (/cloudflare|r2|d1|worker|kv/i.test(type)) return { provider: "cloudflare", isStateful };
  if (/aws|s3|lambda|dynamo|rds|iam|vpc/i.test(type)) return { provider: "aws", isStateful };
  if (/gcp|gcs|google|firestore|cloudrun|pubsub/i.test(type)) return { provider: "gcp", isStateful };
  if (/docker/i.test(type)) return { provider: "docker", isStateful };
  return { provider: "alchemy", isStateful };
}

const STATEFUL_WORDS =
  /^(?:bucket|database|db|d1|r2|kv|s3|dynamo|dynamodb|rds|sql|postgres|mysql|firestore|storage|table|queue)s?$/;

/** Guesses from a logical ID alone (`UsersDb`, `media-bucket`), for when no type is available. */
export function looksStatefulByName(id: string): boolean {
  const words = id
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/);
  return !words.includes("route") && words.some((w) => STATEFUL_WORDS.test(w));
}
