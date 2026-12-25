import { execFileSync } from "node:child_process";

export const WORKMAIL_SHUTDOWN_ISO = "2027-03-31T23:59:59Z";

const SAFE_ID_REGEX = /^[A-Za-z0-9:_./+=,@-]+$/;
const REGION_REGEX = /^[a-z]{2}(?:-[a-z]+)+-\d+$/;
const BUCKET_REGEX = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

export function daysUntilWorkMailShutdown(now = new Date()) {
  const targetMs = Date.parse(WORKMAIL_SHUTDOWN_ISO);
  const diffMs = targetMs - now.getTime();
  return Math.max(0, Math.ceil(diffMs / 86_400_000));
}

export function defaultExecAws(args) {
  const out = execFileSync("aws", [...args, "--output", "json", "--no-cli-pager"], {
    encoding: "utf8",
    maxBuffer: 20 * 1024 * 1024,
  });
  return out.trim() ? JSON.parse(out) : {};
}

function assertSafeValue(value, label, pattern = SAFE_ID_REGEX) {
  if (typeof value !== "string" || !value.trim() || !pattern.test(value.trim())) {
    throw new Error(`Invalid ${label}: ${String(value ?? "")}`);
  }
  return value.trim();
}

function withAwsContext(args, { region, profile }) {
  const out = [...args];
  if (region) out.push("--region", assertSafeValue(region, "region", REGION_REGEX));
  if (profile) out.push("--profile", assertSafeValue(profile, "profile"));
  return out;
}

export function listWorkMailInventory({
  region = "us-east-1",
  orgId,
  profile,
  execAws = defaultExecAws,
} = {}) {
  const ctx = { region, profile };
  const orgSummaries = orgId
    ? [{ OrganizationId: assertSafeValue(orgId, "org-id") }]
    : (execAws(withAwsContext(["workmail", "list-organizations"], ctx)).OrganizationSummaries ?? []);

  const organizations = [];
  for (const summary of orgSummaries) {
    const id = summary.OrganizationId;
    if (!id) continue;
    const domainsRes = execAws(
      withAwsContext(["workmail", "list-mail-domains", "--organization-id", id], ctx),
    );
    const usersRes = execAws(
      withAwsContext(["workmail", "list-users", "--organization-id", id], ctx),
    );
    const groupsRes = execAws(
      withAwsContext(["workmail", "list-groups", "--organization-id", id], ctx),
    );

    const domains = (domainsRes.MailDomains ?? []).map((d) => ({
      domainName: d.DomainName ?? "",
      defaultDomain: Boolean(d.DefaultDomain),
      testDomain: Boolean(d.TestDomain),
    }));

    const users = [];
    for (const u of usersRes.Users ?? []) {
      const state = u.State ?? "UNKNOWN";
      let aliases = [];
      if (state === "ENABLED" && u.Id) {
        const aliasRes = execAws(
          withAwsContext(
            ["workmail", "list-aliases", "--organization-id", id, "--entity-id", u.Id],
            ctx,
          ),
        );
        aliases = aliasRes.Aliases ?? [];
      }
      users.push({
        id: u.Id ?? "",
        name: u.Name ?? "",
        email: u.Email ?? "",
        displayName: u.DisplayName ?? "",
        state,
        aliases,
      });
    }

    const groups = (groupsRes.Groups ?? []).map((g) => ({
      id: g.Id ?? "",
      name: g.Name ?? "",
      email: g.Email ?? "",
      state: g.State ?? "UNKNOWN",
    }));

    organizations.push({
      organizationId: id,
      alias: summary.Alias ?? null,
      state: summary.State ?? null,
      defaultMailDomain: summary.DefaultMailDomain ?? null,
      domains,
      users,
      groups,
    });
  }

  return {
    region,
    checkedAt: new Date().toISOString(),
    daysUntilShutdown: daysUntilWorkMailShutdown(),
    organizations,
  };
}

export function buildExportPolicies({ bucket, kmsKeyArn }) {
  const cleanBucket = assertSafeValue(bucket, "bucket", BUCKET_REGEX);
  const cleanKms = assertSafeValue(kmsKeyArn, "kms-key");

  return {
    trustPolicy: {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { Service: "export.workmail.amazonaws.com" },
          Action: "sts:AssumeRole",
        },
      ],
    },
    permissionsPolicy: {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Action: ["s3:PutObject", "s3:AbortMultipartUpload"],
          Resource: `arn:aws:s3:::${cleanBucket}/*`,
        },
        {
          Effect: "Allow",
          Action: ["kms:GenerateDataKey*", "kms:Decrypt"],
          Resource: cleanKms,
        },
      ],
    },
  };
}

export function buildExportCommand({
  region = "us-east-1",
  orgId,
  entityId,
  bucket,
  prefix = "workmail-exports/",
  kmsKeyArn,
  roleArn,
  profile,
  description = "Pre-retirement Amazon WorkMail archive export",
}) {
  const cleanRegion = assertSafeValue(region, "region", REGION_REGEX);
  const cleanOrg = assertSafeValue(orgId, "org-id");
  const cleanEntity = assertSafeValue(entityId, "entity-id");
  const cleanBucket = assertSafeValue(bucket, "bucket", BUCKET_REGEX);
  const cleanKms = assertSafeValue(kmsKeyArn, "kms-key");
  const cleanRole = assertSafeValue(roleArn, "role-arn");
  const cleanPrefix = assertSafeValue(prefix, "prefix");
  const cleanProfile = profile ? assertSafeValue(profile, "profile") : undefined;

  const args = [
    "workmail",
    "start-mailbox-export-job",
    "--region",
    cleanRegion,
    "--organization-id",
    cleanOrg,
    "--entity-id",
    cleanEntity,
    "--s3-bucket-name",
    cleanBucket,
    "--s3-prefix",
    cleanPrefix,
    "--kms-key-arn",
    cleanKms,
    "--role-arn",
    cleanRole,
    "--description",
    description,
  ];
  if (cleanProfile) args.push("--profile", cleanProfile);

  const shellCommand = [
    "aws",
    ...args.map((a) => (/[\s"'$`\\]/.test(a) ? JSON.stringify(a) : a)),
  ].join(" ");

  return {
    args,
    shellCommand,
    policies: buildExportPolicies({ bucket: cleanBucket, kmsKeyArn: cleanKms }),
    caveats: [
      "StartMailboxExportJob exports MIME email messages and calendar items (ICS) only. Contacts and tasks are excluded and must be exported separately from a mail client.",
      "The S3 bucket and symmetric KMS key must be in the same AWS Region as your WorkMail organization.",
      "StartMailboxExportJob is not a point-in-time snapshot. After switching MX records, wait 48 hours for cached DNS deliveries to settle and run a catch-up export before closing WorkMail.",
    ],
  };
}

export async function runWorkMailExport({
  region = "us-east-1",
  orgId,
  entityId,
  bucket,
  prefix = "workmail-exports/",
  kmsKeyArn,
  roleArn,
  profile,
  description,
  execute = false,
  wait = false,
  pollIntervalMs = 5000,
  maxPolls = 120,
  execAws = defaultExecAws,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
}) {
  const plan = buildExportCommand({
    region,
    orgId,
    entityId,
    bucket,
    prefix,
    kmsKeyArn,
    roleArn,
    profile,
    ...(description ? { description } : {}),
  });

  if (!execute) {
    return {
      mode: "dry-run",
      daysUntilShutdown: daysUntilWorkMailShutdown(),
      ...plan,
    };
  }

  const started = execAws(plan.args);
  const jobId = started.JobId;
  if (!jobId) {
    throw new Error("AWS start-mailbox-export-job did not return a JobId");
  }

  if (!wait) {
    return {
      mode: "started",
      jobId,
      region,
      organizationId: orgId,
      entityId,
      bucket,
      prefix,
      caveats: plan.caveats,
    };
  }

  let latest = null;
  for (let i = 0; i < maxPolls; i++) {
    latest = execAws(
      withAwsContext(
        [
          "workmail",
          "describe-mailbox-export-job",
          "--organization-id",
          orgId,
          "--job-id",
          jobId,
        ],
        { region, profile },
      ),
    );
    const state = latest.State ?? "RUNNING";
    if (state === "COMPLETED" || state === "FAILED" || state === "CANCELLED") {
      return {
        mode: "completed",
        jobId,
        state,
        estimatedProgress: latest.EstimatedProgress ?? null,
        s3Path: latest.S3Path ?? null,
        errorInfo: latest.ErrorInfo ?? null,
        caveats: plan.caveats,
      };
    }
    await sleep(pollIntervalMs);
  }

  return {
    mode: "timed-out-polling",
    jobId,
    state: latest?.State ?? "RUNNING",
    estimatedProgress: latest?.EstimatedProgress ?? null,
    caveats: plan.caveats,
  };
}
