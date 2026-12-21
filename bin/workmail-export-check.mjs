#!/usr/bin/env node
import { auditEmailDns, normalizeDomainInput, normalizeSelectorInput } from "../src/audit.mjs";

function printHelp() {
  console.log(`workmail-export-check — inspect MX, WorkMail routing, SPF, DMARC, and DKIM

Usage:
  workmail-export-check <domain> [domain...] [--selector <name>] [--json] [--timeout <ms>]

Examples:
  workmail-export-check example.com
  workmail-export-check brand1.com brand2.com --selector mh1
  workmail-export-check example.com --json

Full migration checklist: https://mailhats.com/leaving-workmail
Web DNS checker:          https://mailhats.com/email-dns-checker`);
}

function parseArgs(argv) {
  const domains = [];
  let selector;
  let json = false;
  let timeoutMs = 3500;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      help = true;
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--selector") {
      selector = argv[++i];
      if (!selector) throw new Error("--selector requires a value");
    } else if (arg.startsWith("--selector=")) {
      selector = arg.slice("--selector=".length);
    } else if (arg === "--timeout") {
      timeoutMs = Number(argv[++i]);
      if (!Number.isFinite(timeoutMs) || timeoutMs < 200 || timeoutMs > 30000) {
        throw new Error("--timeout must be between 200 and 30000 ms");
      }
    } else if (arg.startsWith("--timeout=")) {
      timeoutMs = Number(arg.slice("--timeout=".length));
      if (!Number.isFinite(timeoutMs) || timeoutMs < 200 || timeoutMs > 30000) {
        throw new Error("--timeout must be between 200 and 30000 ms");
      }
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      const clean = normalizeDomainInput(arg);
      if (!clean) throw new Error(`Invalid domain name: ${arg}`);
      domains.push(clean);
    }
  }

  if (selector !== undefined && normalizeSelectorInput(selector) === "invalid") {
    throw new Error(`Invalid DKIM selector: ${selector}`);
  }

  return { domains, selector, json, timeoutMs, help };
}

function labelStatus(status) {
  if (status === "found") return "[OK]";
  if (status === "selector_needed") return "[SKIP]";
  if (status === "warning") return "[WARN]";
  if (status === "missing") return "[MISSING]";
  return "[ERROR]";
}

function printReport(report) {
  console.log(`\n=== ${report.domain} (checked ${report.checkedAt}) ===`);
  if (report.mx.workmailDetected) {
    console.log("  ! Amazon WorkMail or Amazon SES inbound routing detected (WorkMail ends March 31, 2027)");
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
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
  if (opts.help || opts.domains.length === 0) {
    printHelp();
    process.exit(opts.help ? 0 : 2);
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
    for (const report of reports) printReport(report);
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

main();
