import { promises as dnsPromises } from "node:dns";
const DOMAIN_REGEX = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const SELECTOR_REGEX = /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/;
const IPV4_REGEX = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const RESERVED_SUFFIXES = [".local", ".localhost", ".internal", ".arpa", ".home", ".lan", ".invalid"];
export function normalizeDomainInput(raw) {
    const trimmed = raw.trim().toLowerCase().replace(/\.+$/, "");
    if (!trimmed || trimmed.length > 253)
        return null;
    if (/[\x00-\x20\x7f/:@?&#\\]/.test(trimmed))
        return null;
    if (IPV4_REGEX.test(trimmed) || trimmed.includes(":"))
        return null;
    if (!DOMAIN_REGEX.test(trimmed))
        return null;
    if (RESERVED_SUFFIXES.some((suffix) => trimmed.endsWith(suffix)))
        return null;
    return trimmed;
}
export function normalizeSelectorInput(raw) {
    if (!raw || !raw.trim())
        return null;
    let value = raw.trim().toLowerCase().replace(/\.+$/, "");
    const dkIdx = value.indexOf("._domainkey");
    if (dkIdx > 0)
        value = value.slice(0, dkIdx);
    if (!SELECTOR_REGEX.test(value))
        return "invalid";
    return value;
}
function isAbsenceError(err) {
    const code = err?.code;
    return code === "ENODATA" || code === "ENOTFOUND" || code === "NODATA" || code === "NOTFOUND";
}
async function withTimeout(promise, timeoutMs) {
    let timer;
    const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => {
            const err = new Error("DNS query timed out");
            err.code = "ETIMEOUT";
            reject(err);
        }, timeoutMs);
    });
    try {
        return await Promise.race([promise, timeout]);
    }
    finally {
        if (timer)
            clearTimeout(timer);
    }
}
function detectMailProvider(mxRecords, autodiscoverTargets) {
    const exchanges = mxRecords.map((r) => r.exchange.toLowerCase().replace(/\.$/, ""));
    const hasWorkMailAutodiscover = autodiscoverTargets.some((t) => /\.awsapps\.com$/i.test(t.replace(/\.$/, "")));
    const hasAwsInbound = exchanges.some((ex) => /^inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/.test(ex));
    if (hasAwsInbound && hasWorkMailAutodiscover) {
        return { provider: "Amazon WorkMail", workmailDetected: true };
    }
    if (hasAwsInbound) {
        return { provider: "Amazon WorkMail or Amazon SES inbound", workmailDetected: true };
    }
    if (exchanges.some((ex) => ex.endsWith(".google.com") || ex.endsWith(".googlemail.com") || ex === "smtp.google.com")) {
        return { provider: "Google Workspace", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".mail.protection.outlook.com"))) {
        return { provider: "Microsoft 365", workmailDetected: false };
    }
    if (exchanges.some((ex) => /(?:^|\.)zoho\.(?:com|eu|in|com\.au|jp)$/.test(ex))) {
        return { provider: "Zoho Mail", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".messagingengine.com"))) {
        return { provider: "Fastmail", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".protonmail.ch"))) {
        return { provider: "Proton Mail", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".migadu.com"))) {
        return { provider: "Migadu", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex === "mailserver.purelymail.com")) {
        return { provider: "Purelymail", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".mx.cloudflare.net"))) {
        return { provider: "Cloudflare Email Routing", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".improvmx.com"))) {
        return { provider: "ImprovMX", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".forwardemail.net"))) {
        return { provider: "Forward Email", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".mail.icloud.com"))) {
        return { provider: "iCloud Mail", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".registrar-servers.com") || ex.endsWith(".privateemail.com"))) {
        return { provider: "Namecheap", workmailDetected: false };
    }
    if (exchanges.some((ex) => ex.endsWith(".titan.email"))) {
        return { provider: "Titan Mail", workmailDetected: false };
    }
    return { provider: null, workmailDetected: hasWorkMailAutodiscover };
}
function joinTxt(chunks) {
    return chunks.join("").trim();
}
export function createNodeDnsResolver() {
    return {
        resolveMx: (hostname) => dnsPromises.resolveMx(hostname),
        resolveTxt: (hostname) => dnsPromises.resolveTxt(hostname),
        resolveCname: (hostname) => dnsPromises.resolveCname(hostname),
    };
}
export async function auditEmailDns(rawDomain, options = {}) {
    const domain = normalizeDomainInput(rawDomain);
    if (!domain) {
        throw new Error("Invalid domain name");
    }
    const selector = normalizeSelectorInput(options.selector);
    if (selector === "invalid") {
        throw new Error("Invalid DKIM selector");
    }
    const resolver = options.resolver ?? createNodeDnsResolver();
    const timeoutMs = options.timeoutMs ?? 3500;
    const checkedAt = (options.now ?? (() => new Date()))().toISOString();
    const [mxOutcome, autodiscoverOutcome, rootTxtOutcome, dmarcTxtOutcome, dkim] = await Promise.all([
        withTimeout(resolver.resolveMx(domain), timeoutMs)
            .then((records) => ({ ok: true, records }))
            .catch((error) => ({ ok: false, error })),
        withTimeout(resolver.resolveCname(`autodiscover.${domain}`), timeoutMs)
            .then((targets) => targets.map((t) => t.replace(/\.$/, "")))
            .catch(() => []),
        withTimeout(resolver.resolveTxt(domain), timeoutMs)
            .then((records) => ({ ok: true, records: records.map(joinTxt) }))
            .catch((error) => ({ ok: false, error })),
        withTimeout(resolver.resolveTxt(`_dmarc.${domain}`), timeoutMs)
            .then((records) => ({ ok: true, records: records.map(joinTxt) }))
            .catch((error) => ({ ok: false, error })),
        selector
            ? (async () => {
                const host = `${selector}._domainkey.${domain}`;
                try {
                    const cnames = await withTimeout(resolver.resolveCname(host), timeoutMs);
                    const cleaned = cnames.map((c) => c.replace(/\.$/, "")).filter(Boolean);
                    if (cleaned.length > 0) {
                        return {
                            status: "found",
                            selector,
                            host,
                            recordType: "CNAME",
                            values: cleaned,
                            summary: `Found CNAME DKIM record at ${host}.`,
                        };
                    }
                }
                catch (err) {
                    if (!isAbsenceError(err)) {
                        return {
                            status: "error",
                            selector,
                            host,
                            recordType: null,
                            values: [],
                            summary: `Lookup failed for ${host}. Try again in a moment.`,
                        };
                    }
                }
                try {
                    const txts = await withTimeout(resolver.resolveTxt(host), timeoutMs);
                    const joined = txts.map(joinTxt).filter(Boolean);
                    if (joined.length > 0) {
                        return {
                            status: "found",
                            selector,
                            host,
                            recordType: "TXT",
                            values: joined,
                            summary: `Found TXT DKIM record at ${host}.`,
                        };
                    }
                    return {
                        status: "missing",
                        selector,
                        host,
                        recordType: null,
                        values: [],
                        summary: `No CNAME or TXT record found at ${host}.`,
                    };
                }
                catch (err) {
                    if (isAbsenceError(err)) {
                        return {
                            status: "missing",
                            selector,
                            host,
                            recordType: null,
                            values: [],
                            summary: `No CNAME or TXT record found at ${host}.`,
                        };
                    }
                    return {
                        status: "error",
                        selector,
                        host,
                        recordType: null,
                        values: [],
                        summary: `Lookup failed for ${host}. Try again in a moment.`,
                    };
                }
            })()
            : Promise.resolve({
                status: "selector_needed",
                selector: null,
                host: null,
                recordType: null,
                values: [],
                summary: "Selector needed. Enter a DKIM selector (for example mh1, google, or selector1) to inspect DKIM; omitting one does not mean DKIM is missing.",
            }),
    ]);
    // Build MX result
    let mx;
    if (!mxOutcome.ok) {
        if (isAbsenceError(mxOutcome.error)) {
            mx = {
                status: "missing",
                records: [],
                detectedProvider: null,
                workmailDetected: autodiscoverOutcome.some((t) => /\.awsapps\.com$/i.test(t)),
                autodiscoverTargets: autodiscoverOutcome,
                summary: `No MX records found for ${domain}. Incoming mail cannot route to this domain until MX records are published.`,
            };
        }
        else {
            mx = {
                status: "error",
                records: [],
                detectedProvider: null,
                workmailDetected: false,
                autodiscoverTargets: autodiscoverOutcome,
                summary: `DNS lookup timed out or failed when checking MX records for ${domain}.`,
            };
        }
    }
    else {
        const sorted = [...mxOutcome.records]
            .map((r) => ({ priority: r.priority, exchange: r.exchange.replace(/\.$/, "") }))
            .sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));
        if (sorted.length === 0) {
            mx = {
                status: "missing",
                records: [],
                detectedProvider: null,
                workmailDetected: autodiscoverOutcome.some((t) => /\.awsapps\.com$/i.test(t)),
                autodiscoverTargets: autodiscoverOutcome,
                summary: `No MX records found for ${domain}.`,
            };
        }
        else {
            const detected = detectMailProvider(sorted, autodiscoverOutcome);
            const summary = detected.provider
                ? `Found ${sorted.length} MX ${sorted.length === 1 ? "record" : "records"} pointing to ${detected.provider}.`
                : `Found ${sorted.length} MX ${sorted.length === 1 ? "record" : "records"} for ${domain}.`;
            mx = {
                status: "found",
                records: sorted,
                detectedProvider: detected.provider,
                workmailDetected: detected.workmailDetected,
                autodiscoverTargets: autodiscoverOutcome,
                summary,
            };
        }
    }
    // Build SPF result
    let spf;
    if (!rootTxtOutcome.ok) {
        if (isAbsenceError(rootTxtOutcome.error)) {
            spf = {
                status: "missing",
                records: [],
                includes: [],
                allQualifier: null,
                summary: `No SPF TXT record found at ${domain}.`,
            };
        }
        else {
            spf = {
                status: "error",
                records: [],
                includes: [],
                allQualifier: null,
                summary: `DNS lookup failed when checking TXT records for ${domain}.`,
            };
        }
    }
    else {
        const spfRecords = rootTxtOutcome.records.filter((r) => /^v=spf1(?:\s|$)/i.test(r));
        const includes = [
            ...new Set(spfRecords.flatMap((r) => [...r.matchAll(/\binclude:([^\s]+)/gi)].map((m) => m[1]).filter(Boolean))),
        ];
        const allMatch = spfRecords[0]?.match(/(?:^|\s)([~?+-]?all)(?:\s|$)/i);
        const allQualifier = allMatch?.[1]?.toLowerCase() ?? null;
        if (spfRecords.length === 0) {
            spf = {
                status: "missing",
                records: [],
                includes: [],
                allQualifier: null,
                summary: `No SPF record (v=spf1) found at ${domain}.`,
            };
        }
        else if (spfRecords.length > 1) {
            spf = {
                status: "warning",
                records: spfRecords,
                includes,
                allQualifier,
                summary: `Found ${spfRecords.length} SPF records at ${domain}. Receiving servers treat multiple v=spf1 TXT records as an SPF permanent error; merge them into one record.`,
            };
        }
        else {
            spf = {
                status: "found",
                records: spfRecords,
                includes,
                allQualifier,
                summary: `Found one SPF record at ${domain}${allQualifier ? ` ending in ${allQualifier}` : ""}.`,
            };
        }
    }
    // Build DMARC result
    const dmarcHost = `_dmarc.${domain}`;
    let dmarc;
    if (!dmarcTxtOutcome.ok) {
        if (isAbsenceError(dmarcTxtOutcome.error)) {
            dmarc = {
                status: "missing",
                host: dmarcHost,
                records: [],
                policy: null,
                hasRua: false,
                summary: `No DMARC TXT record found at ${dmarcHost}.`,
            };
        }
        else {
            dmarc = {
                status: "error",
                host: dmarcHost,
                records: [],
                policy: null,
                hasRua: false,
                summary: `DNS lookup failed when checking ${dmarcHost}.`,
            };
        }
    }
    else {
        const dmarcRecords = dmarcTxtOutcome.records.filter((r) => /^v=DMARC1\s*;/i.test(r));
        const policyMatch = dmarcRecords[0]?.match(/(?:^|;\s*)p=(none|quarantine|reject)(?:\s*;|$)/i);
        const policy = policyMatch?.[1]?.toLowerCase() ?? null;
        const hasRua = dmarcRecords.some((r) => /(?:^|;\s*)rua=mailto:/i.test(r));
        if (dmarcRecords.length === 0) {
            dmarc = {
                status: "missing",
                host: dmarcHost,
                records: [],
                policy: null,
                hasRua: false,
                summary: `No DMARC policy (v=DMARC1) found at ${dmarcHost}.`,
            };
        }
        else if (dmarcRecords.length > 1 || !policy) {
            dmarc = {
                status: "warning",
                host: dmarcHost,
                records: dmarcRecords,
                policy,
                hasRua,
                summary: dmarcRecords.length > 1
                    ? `Found ${dmarcRecords.length} DMARC records at ${dmarcHost}. Keep a single v=DMARC1 record.`
                    : `Found a DMARC record at ${dmarcHost}, but could not read a valid p= policy.`,
            };
        }
        else {
            dmarc = {
                status: "found",
                host: dmarcHost,
                records: dmarcRecords,
                policy,
                hasRua,
                summary: `Found DMARC record at ${dmarcHost} with policy p=${policy}.`,
            };
        }
    }
    // Migration notes (factual, never overclaiming inbox placement)
    const migrationNotes = [];
    if (mx.workmailDetected) {
        migrationNotes.push("AWS inbound MX or WorkMail autodiscover records detected. If this domain runs on Amazon WorkMail, export mailboxes to Amazon S3 and switch MX records before March 31, 2027.");
    }
    if (mx.status === "found" && mx.records.length > 0) {
        migrationNotes.push("Record your existing MX values before changing mail providers so you can roll back cleanly if needed.");
    }
    if (spf.status === "warning") {
        migrationNotes.push("Consolidate duplicate SPF records into one v=spf1 entry before switching outgoing mail hosts.");
    }
    if (dmarc.status === "missing") {
        migrationNotes.push("Consider publishing a starting DMARC record (for example v=DMARC1; p=none) alongside SPF and DKIM.");
    }
    if (dkim.status === "selector_needed") {
        migrationNotes.push("DKIM records live under provider-specific selector names; supply a selector above to inspect a specific key.");
    }
    migrationNotes.push("DNS presence checks show published routing and policy records only; send and receive test messages after any cutover to confirm real delivery.");
    return {
        domain,
        checkedAt,
        mx,
        spf,
        dmarc,
        dkim,
        migrationNotes,
    };
}
//# sourceMappingURL=index.js.map