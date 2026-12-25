import { daysUntilWorkMailShutdown } from "./workmail.mjs";

function formatMxSummary(report) {
  if (report.mx.records.length === 0) return "None found";
  return report.mx.records.map((r) => `${r.priority} ${r.exchange}`).join("<br>");
}

export function renderCutoverReport({ dnsReports = [], inventory = null, now = new Date() } = {}) {
  const dateStr = now.toISOString().slice(0, 10);
  const daysLeft = daysUntilWorkMailShutdown(now);
  const workmailDomains = dnsReports.filter((r) => r.mx.workmailDetected);

  const lines = [
    "# Amazon WorkMail Migration & DNS Cutover Report",
    "",
    `- **Generated:** ${dateStr} UTC`,
    `- **Amazon WorkMail end of support:** March 31, 2027 (**${daysLeft} days remaining**)`,
    `- **Domains audited:** ${dnsReports.length} (${workmailDomains.length} pointing at Amazon WorkMail / AWS SES inbound)`,
    "",
  ];

  if (dnsReports.length > 0) {
    lines.push(
      "## 1. Current DNS & Rollback Inventory",
      "",
      "Save these existing MX, SPF, DMARC, and autodiscover records before changing providers so you can roll back cleanly if needed.",
      "",
      "| Domain | Detected provider | WorkMail / AWS inbound | Existing MX (rollback) | SPF | DMARC | DKIM |",
      "| --- | --- | --- | --- | --- | --- | --- |",
    );
    for (const r of dnsReports) {
      const provider = r.mx.detectedProvider ?? "Unknown";
      const wmFlag = r.mx.workmailDetected ? "Yes" : "No";
      const spf =
        r.spf.status === "warning"
          ? `Warning (${r.spf.records.length} records)`
          : r.spf.status;
      const dmarc = r.dmarc.policy ? `p=${r.dmarc.policy}` : r.dmarc.status;
      const dkim = r.dkim.selector ? `${r.dkim.status} (${r.dkim.selector})` : "Selector not supplied";
      lines.push(
        `| \`${r.domain}\` | ${provider} | ${wmFlag} | \`${formatMxSummary(r)}\` | ${spf} | ${dmarc} | ${dkim} |`,
      );
    }
    lines.push("");

    const warnings = [];
    for (const r of dnsReports) {
      if (r.spf.status === "warning") {
        warnings.push(`- **${r.domain}:** ${r.spf.summary}`);
      }
      if (r.mx.autodiscoverTargets.length > 0) {
        warnings.push(
          `- **${r.domain}:** \`autodiscover.${r.domain}\` CNAME points to \`${r.mx.autodiscoverTargets.join(", ")}\`. Remove or replace it when retiring WorkMail.`,
        );
      }
    }
    if (warnings.length > 0) {
      lines.push("### Flags to fix before cutover", "", ...warnings, "");
    }
  }

  if (inventory && Array.isArray(inventory.organizations) && inventory.organizations.length > 0) {
    lines.push("## 2. Amazon WorkMail Organization Inventory", "");
    for (const org of inventory.organizations) {
      lines.push(
        `### Organization \`${org.organizationId}\`${org.alias ? ` (${org.alias})` : ""}`,
        "",
        `- **Domains:** ${org.domains.map((d) => `\`${d.domainName}\``).join(", ") || "None"}`,
        `- **Users:** ${org.users.length} (${org.users.filter((u) => u.state === "ENABLED").length} enabled)`,
        `- **Groups:** ${org.groups.length}`,
        "",
      );
      if (org.users.length > 0) {
        lines.push("| User ID | Email | State | Aliases |", "| --- | --- | --- | --- |");
        for (const u of org.users) {
          lines.push(
            `| \`${u.id}\` | \`${u.email}\` | ${u.state} | ${u.aliases.map((a) => `\`${a}\``).join(", ") || "None"} |`,
          );
        }
        lines.push("");
      }
    }
  }

  lines.push(
    "## Cutover Checklist (Before March 31, 2027)",
    "",
    "- [ ] Inventory every domain, mailbox, alias, group, forwarding rule, calendar, and contact list.",
    "- [ ] Create a same-Region private Amazon S3 bucket (Block Public Access enabled), symmetric KMS key, and IAM role trusting `export.workmail.amazonaws.com`.",
    "- [ ] Export every WorkMail mailbox with `StartMailboxExportJob` (`workmail-export-check export ... --execute --wait`).",
    "- [ ] **Export contacts and tasks separately from a mail client** (`StartMailboxExportJob` exports MIME messages and ICS calendars only).",
    "- [ ] Verify every S3 `.zip` export succeeded and can be read back cleanly.",
    "- [ ] Set up your replacement email host, verify domain ownership, DKIM, SPF (keep a single `v=spf1` record), and DMARC while WorkMail still receives mail.",
    "- [ ] Lower your existing MX record TTL (for example to 300 seconds) 24 hours before switching.",
    "- [ ] Switch MX records to your new host during a low-traffic window and remove old `autodiscover.<domain>` WorkMail CNAMEs.",
    "- [ ] Send and receive real test messages from external accounts and confirm SPF, DKIM, and DMARC pass.",
    "- [ ] Wait 48 hours for cached DNS deliveries to settle, run a final catch-up export for any late messages in WorkMail, and keep your verified S3 archive before closing WorkMail.",
    "",
    "---",
    "",
    "Primary references:",
    "- AWS WorkMail end of support: https://docs.aws.amazon.com/workmail/latest/adminguide/workmail-end-of-support.html",
    "- AWS `StartMailboxExportJob`: https://docs.aws.amazon.com/workmail/latest/APIReference/API_StartMailboxExportJob.html",
    "- Web DNS checker, checklist & S3 walkthrough: https://mailhats.com/email-dns-checker · https://mailhats.com/leaving-workmail · https://mailhats.com/workmail-export",
    "",
    "Generated locally by `workmail-export-check` (MIT), built by Justin Cahoon, maker of Mailhats (hosted email for multi-brand founders).",
    "",
  );

  return lines.join("\n");
}
