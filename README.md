# workmail-export-check

Zero-dependency Node.js CLI that inspects live email DNS records (MX, Amazon WorkMail inbound and autodiscover routing, SPF, DMARC, and optional DKIM selectors) so you can inventory custom domains before migrating off Amazon WorkMail (end of support: March 31, 2027) or Gmail POP retrieval (January 2027).

Built by [Mailhats](https://mailhats.com). A web version of the same lookup runs at [mailhats.com/email-dns-checker](https://mailhats.com/email-dns-checker), alongside the printable 10-step WorkMail migration checklist at [mailhats.com/leaving-workmail](https://mailhats.com/leaving-workmail) and the AWS `StartMailboxExportJob` S3 export walkthrough at [mailhats.com/workmail-export](https://mailhats.com/workmail-export).

## Usage

Requires Node.js 20 or newer. No external packages or credentials are needed.

```bash
npx workmail-export-check example.com
npx workmail-export-check northloaf.example tuesdayletter.example --selector mh1
npx workmail-export-check example.com --json
```

### Flags

- `--selector <name>`: Optional DKIM selector to inspect at `<selector>._domainkey.<domain>` (for example `google`, `selector1`, or `mh1`).
- `--json`: Print machine-readable JSON output.
- `--timeout <ms>`: Per-query DNS timeout in milliseconds (default `3500`).
- `-h`, `--help`: Print usage help.

### Exit codes

- `0`: All checked domains completed with no lookup errors or warnings.
- `1`: One or more domains have missing/warning DNS configuration or lookup errors.
- `2`: Invalid CLI arguments.

## What it checks

1. **MX & Autodiscover:** Lists all MX records ordered by priority, checks `autodiscover.<domain>`, detects Amazon WorkMail / Amazon SES inbound routing and common hosts (Google Workspace, Microsoft 365, Zoho, Fastmail, Proton, Migadu, Purelymail, Cloudflare, iCloud).
2. **SPF:** Inspects apex TXT `v=spf1` records and flags missing or duplicate SPF entries (multiple `v=spf1` records trigger an SPF permanent error).
3. **DMARC:** Inspects `_dmarc.<domain>`, parses `p=` policy and `rua=` reporting tag.
4. **DKIM (optional):** When `--selector` is provided, checks CNAME and TXT at `<selector>._domainkey.<domain>`.

DNS presence checks report published routing and policy records only. Always send and receive real test messages after switching mail hosts.

## License

MIT
