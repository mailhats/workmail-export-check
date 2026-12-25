import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { auditEmailDns } from "../src/audit.mjs";
import { renderCutoverReport } from "../src/report.mjs";
import {
  buildExportCommand,
  daysUntilWorkMailShutdown,
  listWorkMailInventory,
  runWorkMailExport,
} from "../src/workmail.mjs";

const CLI_PATH = fileURLToPath(new URL("../bin/workmail-export-check.mjs", import.meta.url));

test("calculates days remaining until March 31, 2027", () => {
  assert.equal(daysUntilWorkMailShutdown(new Date("2027-03-30T23:59:59Z")), 1);
  assert.equal(daysUntilWorkMailShutdown(new Date("2027-04-05T00:00:00Z")), 0);
});

test("lists WorkMail inventory from mocked AWS CLI calls", () => {
  const calls = [];
  const execAws = (args) => {
    calls.push(args);
    const cmd = args[1];
    if (cmd === "list-organizations") {
      return {
        OrganizationSummaries: [
          { OrganizationId: "m-abc123", Alias: "northloaf", State: "Active", DefaultMailDomain: "northloaf.example" },
        ],
      };
    }
    if (cmd === "list-mail-domains") {
      return { MailDomains: [{ DomainName: "northloaf.example", DefaultDomain: true, TestDomain: false }] };
    }
    if (cmd === "list-users") {
      return {
        Users: [
          { Id: "S-1-5-21-100", Name: "robin", Email: "robin@northloaf.example", State: "ENABLED" },
          { Id: "S-1-5-21-101", Name: "old", Email: "old@northloaf.example", State: "DELETED" },
        ],
      };
    }
    if (cmd === "list-aliases") {
      return { Aliases: ["hello@northloaf.example", "orders@northloaf.example"] };
    }
    if (cmd === "list-groups") {
      return { Groups: [{ Id: "S-1-5-21-200", Name: "team", Email: "team@northloaf.example", State: "ENABLED" }] };
    }
    throw new Error(`Unexpected AWS call: ${args.join(" ")}`);
  };

  const inv = listWorkMailInventory({ region: "us-east-1", profile: "workmail-prod", execAws });
  assert.equal(inv.organizations.length, 1);
  assert.equal(inv.organizations[0].domains[0].domainName, "northloaf.example");
  assert.equal(inv.organizations[0].users[0].aliases.length, 2);
  assert.equal(inv.organizations[0].users[1].aliases.length, 0);
  assert.ok(calls.every((c) => c.includes("--profile") && c.includes("workmail-prod")));
});

test("buildExportCommand and runWorkMailExport stay dry-run by default and poll on --execute --wait", async () => {
  const baseOpts = {
    region: "us-east-1",
    orgId: "m-abc123",
    entityId: "S-1-5-21-100",
    bucket: "northloaf-workmail-archive",
    kmsKeyArn: "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
    roleArn: "arn:aws:iam::111122223333:role/WorkMailMailboxExportRole",
  };

  let invoked = false;
  const dry = await runWorkMailExport({
    ...baseOpts,
    execAws: () => {
      invoked = true;
      return {};
    },
  });
  assert.equal(invoked, false);
  assert.equal(dry.mode, "dry-run");
  assert.ok(dry.shellCommand.includes("start-mailbox-export-job"));
  assert.equal(dry.policies.trustPolicy.Statement[0].Principal.Service, "export.workmail.amazonaws.com");

  let polls = 0;
  const live = await runWorkMailExport({
    ...baseOpts,
    execute: true,
    wait: true,
    pollIntervalMs: 1,
    sleep: async () => {},
    execAws: (args) => {
      if (args[1] === "start-mailbox-export-job") return { JobId: "job-789" };
      if (args[1] === "describe-mailbox-export-job") {
        polls += 1;
        return polls < 2
          ? { State: "RUNNING", EstimatedProgress: 50 }
          : { State: "COMPLETED", EstimatedProgress: 100, S3Path: "workmail-exports/job-789.zip" };
      }
      throw new Error(`Unexpected call: ${args.join(" ")}`);
    },
  });
  assert.equal(live.mode, "completed");
  assert.equal(live.jobId, "job-789");
  assert.equal(live.state, "COMPLETED");
  assert.equal(polls, 2);
});

test("buildExportCommand rejects unsafe bucket names", () => {
  assert.throws(
    () =>
      buildExportCommand({
        orgId: "m-abc",
        entityId: "S-1-5",
        bucket: "BAD_BUCKET;rm -rf /",
        kmsKeyArn: "arn:aws:kms:us-east-1:111122223333:key/abc",
        roleArn: "arn:aws:iam::111122223333:role/test",
      }),
    /Invalid bucket/,
  );
});

test("renderCutoverReport builds dated Markdown checklist with rollback MX values", async () => {
  const report = await auditEmailDns("northloaf.example", {
    selector: "mh1",
    now: () => new Date("2026-12-25T12:00:00Z"),
    resolver: {
      async resolveMx() {
        return [{ priority: 10, exchange: "inbound-smtp.us-east-1.amazonaws.com" }];
      },
      async resolveCname(host) {
        if (host.startsWith("autodiscover.")) return ["autodiscover.mail.us-east-1.awsapps.com"];
        const err = new Error("ENOTFOUND");
        err.code = "ENOTFOUND";
        throw err;
      },
      async resolveTxt(host) {
        if (host.startsWith("_dmarc.")) return [["v=DMARC1; p=none"]];
        return [["v=spf1 include:amazonses.com ~all"], ["v=spf1 include:old.example ~all"]];
      },
    },
  });

  const md = renderCutoverReport({ dnsReports: [report], now: new Date("2026-12-25T12:00:00Z") });
  assert.ok(md.includes("March 31, 2027"));
  assert.ok(md.includes("northloaf.example"));
  assert.ok(md.includes("inbound-smtp.us-east-1.amazonaws.com"));
  assert.ok(md.includes("Export contacts and tasks separately"));
  assert.ok(md.includes("Flags to fix before cutover"));
});

test("CLI --help and export dry-run work cleanly", () => {
  const helpOut = execFileSync("node", [CLI_PATH, "--help"], { encoding: "utf8" });
  assert.ok(helpOut.includes("workmail-export-check inventory"));
  assert.ok(helpOut.includes("workmail-export-check export"));

  const dryOut = execFileSync(
    "node",
    [
      CLI_PATH,
      "export",
      "--org-id",
      "m-123",
      "--entity-id",
      "S-1-5-21-1",
      "--bucket",
      "my-workmail-archive",
      "--kms-key",
      "arn:aws:kms:us-east-1:111122223333:key/abc",
      "--role-arn",
      "arn:aws:iam::111122223333:role/WorkMailExport",
      "--json",
    ],
    { encoding: "utf8" },
  );
  const parsed = JSON.parse(dryOut);
  assert.equal(parsed.mode, "dry-run");
  assert.ok(parsed.shellCommand.includes("start-mailbox-export-job"));
});
