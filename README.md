# workmail-export-check

Zero-dependency Node.js CLI for teams and founders migrating off **Amazon WorkMail** before end of support on **March 31, 2027** (and auditing custom domains ahead of Gmail's **January 2027** POP retrieval retirement).

- **Zero npm dependencies**, zero telemetry, runs completely locally on Node.js 20+.
- **Audit live DNS** across one or many domains (`MX`, WorkMail `autodiscover`, duplicate `SPF`, `DMARC`, optional `DKIM` selector).
- **Generate a dated Markdown cutover checklist** with days remaining until March 31, 2027 and your rollback MX table.
- **Inventory Amazon WorkMail organizations** (domains, enabled users, aliases, groups) using your existing local AWS CLI credentials.
- **Preview or execute `StartMailboxExportJob` to Amazon S3** with a safe dry-run default that prints the exact AWS CLI command, IAM trust/permissions policies, and contacts/tasks reminders.

> **Important boundary:** The `inventory` and `export` commands talk to **your existing AWS WorkMail account** via your local `aws` CLI so you can archive old mail before shutdown. Mailhats itself is a hosted private email service and requires **no AWS account**.

Web utilities and documentation:
- Live browser DNS checker: https://mailhats.com/email-dns-checker
- Printable 10-step WorkMail migration checklist: https://mailhats.com/leaving-workmail
- AWS `StartMailboxExportJob` S3 walkthrough: https://mailhats.com/workmail-export
- Multi-brand shared mailbox guide: https://mailhats.com/shared-brand-inbox

## Usage

Requires Node.js 20 or newer. `dns` and `report` need no AWS CLI or credentials.

### 1. Audit email DNS for one or more domains

```bash
npx workmail-export-check example.com
npx workmail-export-check dns brand1.com brand2.com --selector mh1
npx workmail-export-check dns --file domains.txt --json
```

### 2. Generate a dated Markdown migration checklist

```bash
npx workmail-export-check report brand1.com brand2.com --out workmail-cutover.md
```

### 3. Inventory your existing Amazon WorkMail org (uses local `aws` CLI, read-only)

```bash
npx workmail-export-check inventory --region us-east-1 --profile your-aws-profile
```

### 4. Preview or run `StartMailboxExportJob` to Amazon S3

Defaults to a safe **dry-run** that prints the exact `aws workmail start-mailbox-export-job` command and required S3/KMS IAM policies:

```bash
npx workmail-export-check export \
  --region us-east-1 \
  --org-id m-1234567890abcdef1234567890abcdef \
  --entity-id S-1-5-21-xxxxxxxx-xxxxxxxx-xxxxxxxx-xxxx \
  --bucket your-workmail-archive-bucket \
  --kms-key arn:aws:kms:us-east-1:111122223333:key/your-key-id \
  --role-arn arn:aws:iam::111122223333:role/WorkMailMailboxExportRole
```

Add `--execute --wait` to start the export job and poll `describe-mailbox-export-job` until it finishes.

> **Gotcha:** AWS `StartMailboxExportJob` exports MIME messages and calendar items (ICS) only. Contacts and tasks are excluded and must be exported separately from a mail client. Because exports are not point-in-time snapshots, wait 48 hours after switching MX records and run a final catch-up export before closing WorkMail.

## Exit codes

- `0`: Command succeeded with no DNS errors or warnings.
- `1`: One or more audited domains have missing/warning DNS records, lookup errors, or a failed export job.
- `2`: Invalid CLI arguments.

---

Built by Justin Cahoon, maker of [Mailhats](https://mailhats.com) (hosted private email for founders running several small brands behind one browser sign-in).

## License

MIT
