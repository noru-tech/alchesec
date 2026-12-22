import type { CloudProvider } from "@alchesec/core";

export interface ResourceCatalogEntry {
  provider: CloudProvider;
  resourceType: string;
  isStateful: boolean;
  isPublicEntrypoint: boolean;
}

/**
 * Maps Alchemy v2 member paths (e.g. "Cloudflare.R2.Bucket") and v1 named constructors
 * (e.g. "R2Bucket", "Worker") to canonical IR resource metadata.
 */
export const RESOURCE_CATALOG: Record<string, ResourceCatalogEntry> = {
  // Cloudflare v2
  "cloudflare.worker": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.r2.bucket": {
    provider: "cloudflare",
    resourceType: "cloudflare:r2:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  // Alchemy v2 resource types that differ from their call path
  "cloudflare.d1database": {
    provider: "cloudflare",
    resourceType: "cloudflare:d1:database",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.hyperdrive": {
    provider: "cloudflare",
    resourceType: "cloudflare:hyperdrive",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.d1.database": {
    provider: "cloudflare",
    resourceType: "cloudflare:d1:database",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.kv.namespace": {
    provider: "cloudflare",
    resourceType: "cloudflare:kv:namespace",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.access.application": {
    provider: "cloudflare",
    resourceType: "cloudflare:access:application",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "cloudflare.access.policy": {
    provider: "cloudflare",
    resourceType: "cloudflare:access:policy",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "cloudflare.dns.record": {
    provider: "cloudflare",
    resourceType: "cloudflare:dns:record",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.container": {
    provider: "cloudflare",
    resourceType: "cloudflare:container",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.durableobject": {
    provider: "cloudflare",
    resourceType: "cloudflare:durable-object",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.queues.queue": {
    provider: "cloudflare",
    resourceType: "cloudflare:queues:queue",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.hyperdrive.connection": {
    provider: "cloudflare",
    resourceType: "cloudflare:hyperdrive",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "cloudflare.website.vite": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.nextjs": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.staticsite": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.astro": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.nuxt": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.sveltekit": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.reactrouter": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.tanstackstart": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "cloudflare.website.foldkit": {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  // Cloudflare v1
  worker: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  nextjs: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  vite: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  astro: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  sveltekit: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  nuxt: {
    provider: "cloudflare",
    resourceType: "cloudflare:worker",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  r2bucket: {
    provider: "cloudflare",
    resourceType: "cloudflare:r2:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  d1database: {
    provider: "cloudflare",
    resourceType: "cloudflare:d1:database",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  kvnamespace: {
    provider: "cloudflare",
    resourceType: "cloudflare:kv:namespace",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  dnsrecord: {
    provider: "cloudflare",
    resourceType: "cloudflare:dns:record",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  accesspolicy: {
    provider: "cloudflare",
    resourceType: "cloudflare:access:policy",
    isStateful: false,
    isPublicEntrypoint: false,
  },

  // AWS v2 & v1
  "aws.s3.bucket": {
    provider: "aws",
    resourceType: "aws:s3:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  s3bucket: {
    provider: "aws",
    resourceType: "aws:s3:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.iam.policy": {
    provider: "aws",
    resourceType: "aws:iam:policy",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.iam.role": {
    provider: "aws",
    resourceType: "aws:iam:role",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.lambda.function": {
    provider: "aws",
    resourceType: "aws:lambda:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "aws.dynamodb.table": {
    provider: "aws",
    resourceType: "aws:dynamodb:table",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.vpc.securitygroup": {
    provider: "aws",
    resourceType: "aws:vpc:security-group",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.ec2.securitygroup": {
    provider: "aws",
    resourceType: "aws:vpc:security-group",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.rds.instance": {
    provider: "aws",
    resourceType: "aws:rds:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.rds.cluster": {
    provider: "aws",
    resourceType: "aws:rds:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.rds.aurora": {
    provider: "aws",
    resourceType: "aws:rds:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.sqs.queue": {
    provider: "aws",
    resourceType: "aws:sqs:queue",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "aws.sns.topic": {
    provider: "aws",
    resourceType: "aws:sns:topic",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.ecs.service": {
    provider: "aws",
    resourceType: "aws:ecs:service",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "aws.ecs.task": {
    provider: "aws",
    resourceType: "aws:ecs:task-definition",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.ecs.taskdefinition": {
    provider: "aws",
    resourceType: "aws:ecs:task-definition",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "aws.website.vite": {
    provider: "aws",
    resourceType: "aws:s3:bucket",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "aws.website.nextjs": {
    provider: "aws",
    resourceType: "aws:lambda:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "aws.website.nuxt": {
    provider: "aws",
    resourceType: "aws:lambda:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },

  // GCP v2 & v1 (@alchemy.run/gcp + alchemy/gcp)
  "gcp.iam.binding": {
    provider: "gcp",
    resourceType: "gcp:iam:binding",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.iam.member": {
    provider: "gcp",
    resourceType: "gcp:iam:binding",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.iam.serviceaccount": {
    provider: "gcp",
    resourceType: "gcp:iam:service-account",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.iam.serviceaccountkey": {
    provider: "gcp",
    resourceType: "gcp:iam:service-account-key",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.iam.workloadidentitypool": {
    provider: "gcp",
    resourceType: "gcp:iam:workload-identity-pool",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.iam.workloadidentityprovider": {
    provider: "gcp",
    resourceType: "gcp:iam:workload-identity-provider",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.storage.bucket": {
    provider: "gcp",
    resourceType: "gcp:gcs:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.gcs.bucket": {
    provider: "gcp",
    resourceType: "gcp:gcs:bucket",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.function": {
    provider: "gcp",
    resourceType: "gcp:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.cloudfunction": {
    provider: "gcp",
    resourceType: "gcp:function",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.run.service": {
    provider: "gcp",
    resourceType: "gcp:cloudrun:service",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.cloudrun.service": {
    provider: "gcp",
    resourceType: "gcp:cloudrun:service",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.run.job": {
    provider: "gcp",
    resourceType: "gcp:cloudrun:job",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.cloudrun.job": {
    provider: "gcp",
    resourceType: "gcp:cloudrun:job",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.firestore.database": {
    provider: "gcp",
    resourceType: "gcp:firestore:database",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.sql.instance": {
    provider: "gcp",
    resourceType: "gcp:sql:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.cloudsql.instance": {
    provider: "gcp",
    resourceType: "gcp:sql:instance",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.sql.database": {
    provider: "gcp",
    resourceType: "gcp:sql:database",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.sql.user": {
    provider: "gcp",
    resourceType: "gcp:sql:user",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.secretmanager.secret": {
    provider: "gcp",
    resourceType: "gcp:secretmanager:secret",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.secretmanager.secretversion": {
    provider: "gcp",
    resourceType: "gcp:secretmanager:secret-version",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.artifactregistry.repository": {
    provider: "gcp",
    resourceType: "gcp:artifactregistry:repository",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.compute.network": {
    provider: "gcp",
    resourceType: "gcp:compute:network",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.subnetwork": {
    provider: "gcp",
    resourceType: "gcp:compute:subnetwork",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.firewall": {
    provider: "gcp",
    resourceType: "gcp:compute:firewall",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.address": {
    provider: "gcp",
    resourceType: "gcp:compute:address",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.globaladdress": {
    provider: "gcp",
    resourceType: "gcp:compute:global-address",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.compute.router": {
    provider: "gcp",
    resourceType: "gcp:compute:router",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.sslpolicy": {
    provider: "gcp",
    resourceType: "gcp:compute:ssl-policy",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.securitypolicy": {
    provider: "gcp",
    resourceType: "gcp:compute:security-policy",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.backendbucket": {
    provider: "gcp",
    resourceType: "gcp:compute:backend-bucket",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.compute.backendservice": {
    provider: "gcp",
    resourceType: "gcp:compute:backend-service",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.compute.regionnetworkendpointgroup": {
    provider: "gcp",
    resourceType: "gcp:compute:neg",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.urlmap": {
    provider: "gcp",
    resourceType: "gcp:compute:url-map",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.targethttpsproxy": {
    provider: "gcp",
    resourceType: "gcp:compute:target-https-proxy",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.compute.targethttpproxy": {
    provider: "gcp",
    resourceType: "gcp:compute:target-http-proxy",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.compute.sslcertificate": {
    provider: "gcp",
    resourceType: "gcp:compute:ssl-certificate",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.compute.globalforwardingrule": {
    provider: "gcp",
    resourceType: "gcp:compute:global-forwarding-rule",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "gcp.certificatemanager.certificate": {
    provider: "gcp",
    resourceType: "gcp:certificatemanager:certificate",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.certificatemanager.certificatemap": {
    provider: "gcp",
    resourceType: "gcp:certificatemanager:certificate-map",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.certificatemanager.certificatemapentry": {
    provider: "gcp",
    resourceType: "gcp:certificatemanager:certificate-map-entry",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.certificatemanager.dnsauthorization": {
    provider: "gcp",
    resourceType: "gcp:certificatemanager:dns-authorization",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.servicenetworking.connection": {
    provider: "gcp",
    resourceType: "gcp:servicenetworking:connection",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.cloudscheduler.job": {
    provider: "gcp",
    resourceType: "gcp:cloudscheduler:job",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.logging.metric": {
    provider: "gcp",
    resourceType: "gcp:logging:metric",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.serviceusage.projectservice": {
    provider: "gcp",
    resourceType: "gcp:serviceusage:project-service",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.pubsub.topic": {
    provider: "gcp",
    resourceType: "gcp:pubsub:topic",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.pubsub.subscription": {
    provider: "gcp",
    resourceType: "gcp:pubsub:subscription",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.project": {
    provider: "gcp",
    resourceType: "gcp:project",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  "gcp.bigquery.dataset": {
    provider: "gcp",
    resourceType: "gcp:bigquery:dataset",
    isStateful: true,
    isPublicEntrypoint: false,
  },
  "gcp.bigquery.table": {
    provider: "gcp",
    resourceType: "gcp:bigquery:table",
    isStateful: true,
    isPublicEntrypoint: false,
  },

  // Companion / Custom Alchemy GCP Resource providers
  bucketsettings: {
    provider: "gcp",
    resourceType: "gcp:gcs:bucket-settings",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  sqlinstancesettings: {
    provider: "gcp",
    resourceType: "gcp:sql:instance-settings",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  serverlessbackendservice: {
    provider: "gcp",
    resourceType: "gcp:compute:backend-service",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  projectauditconfigs: {
    provider: "gcp",
    resourceType: "gcp:iam:audit-configs",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  customrole: {
    provider: "gcp",
    resourceType: "gcp:iam:custom-role",
    isStateful: false,
    isPublicEntrypoint: false,
  },
  sqljob: {
    provider: "gcp",
    resourceType: "gcp:cloudrun:job",
    isStateful: false,
    isPublicEntrypoint: false,
  },

  // Docker / Containers
  "docker.container": {
    provider: "docker",
    resourceType: "docker:container",
    isStateful: false,
    isPublicEntrypoint: true,
  },
  "docker.image": {
    provider: "docker",
    resourceType: "docker:image",
    isStateful: false,
    isPublicEntrypoint: false,
  },
};

export function lookupResourceCatalog(
  canonicalCallPath: string,
): ResourceCatalogEntry | undefined {
  const normalized = canonicalCallPath.toLowerCase();
  if (RESOURCE_CATALOG[normalized]) {
    return RESOURCE_CATALOG[normalized];
  }
  // Fallback for bare v1 or aliased constructors like Bucket/Database when qualified by provider
  const parts = normalized.split(".");
  if (parts.length >= 2) {
    const joined2 = `${parts[0]}.${parts[parts.length - 1]}`;
    if (RESOURCE_CATALOG[joined2]) return RESOURCE_CATALOG[joined2];
  }
  return undefined;
}
