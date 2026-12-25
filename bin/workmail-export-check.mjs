#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { auditEmailDns, normalizeDomainInput, normalizeSelectorInput } from "../src/audit.mjs";
import { renderCutoverReport } from "../src/report.mjs";
import { listWorkMailInventory, runWorkMailExport } from "../src/workmail.mjs";

const SUBCOMMANDS = new Set(["dns", "report", "inventory", "export"]);

function printHelp() {
  console.log(`workmail-export-check — audit email DNS, inventory Amazon WorkMail, and prepare S3 exports

Usage:
  workmail-export-check <domain> [domain...] [--selector <name>] [--json]
  workmail-export-check dns <domain...> [--file domains.txt] [--selector <name>] [--json] [--timeout <ms>]
  workmail-export-check report <domain...> [--file domains.txt] [--selector <name>] [--out checklist.md]
  workmail-export-check inventory [--region us-east-1] [--org-id <id>] [--profile <aws-profile>] [--json]
  workmail-export-check export --org-id <id> --entity-id <id> --bucket <name> --kms-key <arn> --role-arn <arn>
                               [--prefix workmail-exports/] [--region us-east-1] [--profile <aws-profile>]
                               [--execute] [--wait] [--json]

Notes:
  - dns and report require Node.js 20+ only (no AWS credentials, no external packages).
  - inventory and export invoke your local AWS CLI (aws workmail) against your existing AWS WorkMail account.
  - export defaults to a safe dry-run preview showing the exact AWS CLI command and IAM policies; pass --execute to run it.

Web DNS checker:      https://mailhats.com/email-dns-checker
Migration checklist:  https://mailhats.com/leaving-workmail
S3 export guide:      https://mailhats.com/workmail-export`);
}

function readDomainsFromFile(filePath) {
  return readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, "").trim())
    .filter(Boolean);
}

function parseCliArgs(argv) {
  let command = "dns";
  let rest = [...argv];
  if (rest.length > 0 && SUBCOMMANDS.has(rest[0])) {
    command = rest.shift();
  }

  const domains = [];
  const opts = {
    command,
    domains,
    file: undefined,
    selector: undefined,
    out: undefined,
    region: "us-east-1",
    orgId: undefined,
    entityId: undefined,
    bucket: undefined,
    prefix: "workmail-exports/",
    kmsKeyArn: undefined,
    roleArn: undefined,
    profile: undefined,
    description: undefined,
    execute: false,
    wait: false,
    json: false,
    timeoutMs: 3500,
    help: false,
  };

  const nextVal = (argvList, idx, flag) => {
    const val = argvList[idx + 1];
    if (!val || val.startsWith("-")) throw new Error(`${flag} requires a value`);
    return val;
  };

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--execute") {
      opts.execute = true;
    } else if (arg === "--wait") {
      opts.wait = true;
    } else if (arg === "--selector") {
      opts.selector = nextVal(rest, i++, "--selector");
    } else if (arg.startsWith("--selector=")) {
      opts.selector = arg.slice("--selector=".length);
    } else if (arg === "--file") {
      opts.file = nextVal(rest, i++, "--file");
    } else if (arg.startsWith("--file=")) {
      opts.file = arg.slice("--file=".length);
    } else if (arg === "--out") {
      opts.out = nextVal(rest, i++, "--out");
    } else if (arg.startsWith("--out=")) {
      opts.out = arg.slice("--out=".length);
    } else if (arg === "--region") {
      opts.region = nextVal(rest, i++, "--region");
    } else if (arg.startsWith("--region=")) {
      opts.region = arg.slice("--region=".length);
    } else if (arg === "--org-id") {
      opts.orgId = nextVal(rest, i++, "--org-id");
    } else if (arg.startsWith("--org-id=")) {
      opts.orgId = arg.slice("--org-id=".length);
    } else if (arg === "--entity-id") {
      opts.entityId = nextVal(rest, i++, "--entity-id");
    } else if (arg.startsWith("--entity-id=")) {
      opts.entityId = arg.slice("--entity-id=".length);
    } else if (arg === "--bucket") {
      opts.bucket = nextVal(rest, i++, "--bucket");
    } else if (arg.startsWith("--bucket=")) {
      opts.bucket = arg.slice("--bucket=".length);
    } else if (arg === "--prefix") {
      opts.prefix = nextVal(rest, i++, "--prefix");
    } else if (arg.startsWith("--prefix=")) {
      opts.prefix = arg.slice("--prefix=".length);
    } else if (arg === "--kms-key") {
      opts.kmsKeyArn = nextVal(rest, i++, "--kms-key");
    } else if (arg.startsWith("--kms-key=")) {
      opts.kmsKeyArn = arg.slice("--kms-key=".length);
    } else if (arg === "--role-arn") {
      opts.roleArn = nextVal(rest, i++, "--role-arn");
    } else if (arg.startsWith("--role-arn=")) {
      opts.roleArn = arg.slice("--role-arn=".length);
    } else if (arg === "--profile") {
      opts.profile = nextVal(rest, i++, "--profile");
    } else if (arg.startsWith("--profile=")) {
      opts.profile = arg.slice("--profile=".length);
    } else if (arg === "--description") {
      opts.description = nextVal(rest, i++, "--description");
    } else if (arg.startsWith("--description=")) {
      opts.description = arg.slice("--description=".length);
    } else if (arg === "--timeout") {
      opts.timeoutMs = Number(nextVal(rest, i++, "--timeout"));
    } else if (arg.startsWith("--timeout=")) {
      opts.timeoutMs = Number(arg.slice("--timeout=".length));
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      domains.push(arg);
    }
  }

  if (opts.file) {
    domains.push(...readDomainsFromFile(opts.file));
  }

  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs < 200 || opts.timeoutMs > 30000) {
    throw new Error("--timeout must be between 200 and 30000 ms");
  }
  if (opts.selector !== undefined && normalizeSelectorInput(opts.selector) === "invalid") {
    throw new Error(`Invalid DKIM selector: ${opts.selector}`);
  }

  if (opts.command === "dns" || opts.command === "report") {
    opts.domains = domains.map((d) => {
      const clean = normalizeDomainInput(d);
      if (!clean) throw new Error(`Invalid domain name: ${d}`);
      return clean;
    });
  }

  return opts;
}

function labelStatus(status) {
  if (status === "found") return "[OK]";
  if (status === "selector_needed") return "[SKIP]";
  if (status === "warning") return "[WARN]";
  if (status === "missing") return "[MISSING]";
  return "[ERROR]";
}

function printDnsReport(report) {
  console.log(`\n=== ${report.domain} (checked ${report.checkedAt}) ===`);
  if (report.mx.workmailDetected) {
    console.log(
      "  ! Amazon WorkMail or Amazon SES inbound routing detected (WorkMail ends March 31, 2027)",
    );
  }
  console.log(`  MX    ${labelStatus(report.mx.status)} ${report.mx.summary}`);
  for (const r of report.mx.records) {
    console.log(`        ${r.priority} ${r.exchange}`);
  }
  for (const t of report.mx.autodiscoverTargets) {
    console.log(`        autodiscover.${report.domain} CNAME -> ${t}`);
  }
  console.log(`  SPF   ${labelStatus(report.spf.status)} ${report.spf.summary}`);
  for (const rec of report.spf.records) {
    console.log(`        ${rec}`);
  }
  console.log(`  DMARC ${labelStatus(report.dmarc.status)} ${report.dmarc.summary}`);
  for (const rec of report.dmarc.records) {
    console.log(`        ${rec}`);
  }
  console.log(`  DKIM  ${labelStatus(report.dkim.status)} ${report.dkim.summary}`);
  for (const val of report.dkim.values) {
    console.log(`        ${report.dkim.host} ${report.dkim.recordType} -> ${val}`);
  }
  if (report.migrationNotes.length > 0) {
    console.log("  Notes:");
    for (const note of report.migrationNotes) {
      console.log(`    - ${note}`);
    }
  }
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (opts.command === "dns") {
    if (opts.domains.length === 0) {
      printHelp();
      process.exit(2);
    }
    const reports = await Promise.all(
      opts.domains.map((domain) =>
        auditEmailDns(domain, {
          selector: opts.selector,
          timeoutMs: opts.timeoutMs,
        }),
      ),
    );
    if (opts.json) {
      console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
    } else {
      for (const report of reports) printDnsReport(report);
      console.log("");
    }
    const hasIssue = reports.some(
      (r) =>
        r.mx.status !== "found" ||
        r.spf.status === "warning" ||
        r.spf.status === "error" ||
        r.dmarc.status === "warning" ||
        r.dmarc.status === "error" ||
        r.dkim.status === "missing" ||
        r.dkim.status === "error",
    );
    process.exit(hasIssue ? 1 : 0);
  }

  if (opts.command === "report") {
    if (opts.domains.length === 0) {
      console.error("Error: report requires at least one domain (or --file domains.txt)");
      process.exit(2);
    }
    const dnsReports = await Promise.all(
      opts.domains.map((domain) =>
        auditEmailDns(domain, {
          selector: opts.selector,
          timeoutMs: opts.timeoutMs,
        }),
      ),
    );
    const md = renderCutoverReport({ dnsReports });
    if (opts.out) {
      writeFileSync(opts.out, md, "utf8");
      console.log(`Wrote cutover report to ${opts.out}`);
    } else {
      process.stdout.write(md);
    }
    process.exit(0);
  }

  if (opts.command === "inventory") {
    try {
      const inv = listWorkMailInventory({
        region: opts.region,
        orgId: opts.orgId,
        profile: opts.profile,
      });
      if (opts.json) {
        console.log(JSON.stringify(inv, null, 2));
      } else {
        console.log(
          `\nAmazon WorkMail inventory (${inv.region}) · ${inv.daysUntilShutdown} days until March 31, 2027`,
        );
        if (inv.organizations.length === 0) {
          console.log("  No WorkMail organizations found in this Region.");
        }
        for (const org of inv.organizations) {
          console.log(`\n=== ${org.organizationId} (${org.alias ?? "unnamed"}) ===`);
          console.log(`  Domains: ${org.domains.map((d) => d.domainName).join(", ") || "none"}`);
          console.log(`  Users (${org.users.length}):`);
          for (const u of org.users) {
            const aliasStr = u.aliases.length > 0 ? ` [aliases: ${u.aliases.join(", ")}]` : "";
            console.log(`    - ${u.email || u.name} (${u.id}, ${u.state})${aliasStr}`);
          }
          if (org.groups.length > 0) {
            console.log(`  Groups (${org.groups.length}):`);
            for (const g of org.groups) {
              console.log(`    - ${g.email || g.name} (${g.id}, ${g.state})`);
            }
          }
        }
        console.log("");
      }
      process.exit(0);
    } catch (err) {
      console.error(`Error running AWS WorkMail inventory: ${err.message}`);
      process.exit(1);
    }
  }

  if (opts.command === "export") {
    try {
      const result = await runWorkMailExport({
        region: opts.region,
        orgId: opts.orgId,
        entityId: opts.entityId,
        bucket: opts.bucket,
        prefix: opts.prefix,
        kmsKeyArn: opts.kmsKeyArn,
        roleArn: opts.roleArn,
        profile: opts.profile,
        description: opts.description,
        execute: opts.execute,
        wait: opts.wait,
      });
      if (opts.json) {
        console.log(JSON.stringify(result, null, 2));
      } else if (result.mode === "dry-run") {
        console.log(
          `\nDry-run preview (pass --execute to start the export job · ${result.daysUntilShutdown} days until March 31, 2027)\n`,
        );
        console.log("AWS CLI command:");
        console.log(`  ${result.shellCommand}\n`);
        console.log("Required IAM trust policy (export.workmail.amazonaws.com):");
        console.log(JSON.stringify(result.policies.trustPolicy, null, 2));
        console.log("\nRequired IAM permissions policy (S3 + KMS):");
        console.log(JSON.stringify(result.policies.permissionsPolicy, null, 2));
        console.log("\nImportant notes:");
        for (const c of result.caveats) console.log(`  - ${c}`);
        console.log("");
      } else {
        console.log(JSON.stringify(result, null, 2));
      }
      process.exit(result.state === "FAILED" || result.state === "CANCELLED" ? 1 : 0);
    } catch (err) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }
  }
}

main();
