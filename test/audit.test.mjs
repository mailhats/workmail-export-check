import assert from "node:assert/strict";
import test from "node:test";
import { auditEmailDns, normalizeDomainInput, normalizeSelectorInput } from "../src/audit.mjs";

test("detects Amazon WorkMail inbound routing and autodiscover", async () => {
  const resolver = {
    async resolveMx() {
      return [{ priority: 10, exchange: "inbound-smtp.us-east-1.amazonaws.com" }];
    },
    async resolveCname(host) {
      if (host.startsWith("autodiscover.")) return ["autodiscover.mail.us-east-1.awsapps.com"];
      if (host.startsWith("mh1._domainkey.")) return ["mh1.dkim.amazonses.com"];
      const err = new Error("ENOTFOUND");
      err.code = "ENOTFOUND";
      throw err;
    },
    async resolveTxt(host) {
      if (host.startsWith("_dmarc.")) return [["v=DMARC1; p=none"]];
      return [["v=spf1 include:amazonses.com ~all"]];
    },
  };

  const report = await auditEmailDns("example.com", { selector: "mh1", resolver });
  assert.equal(report.mx.workmailDetected, true);
  assert.equal(report.mx.detectedProvider, "Amazon WorkMail");
  assert.equal(report.spf.status, "found");
  assert.equal(report.dmarc.policy, "none");
  assert.equal(report.dkim.status, "found");
});

test("rejects URLs, emails, and reserved hosts", () => {
  assert.equal(normalizeDomainInput("https://example.com"), null);
  assert.equal(normalizeDomainInput("user@example.com"), null);
  assert.equal(normalizeDomainInput("localhost"), null);
  assert.equal(normalizeDomainInput("Example.COM."), "example.com");
  assert.equal(normalizeSelectorInput("mh1._domainkey.example.com"), "mh1");
  assert.equal(normalizeSelectorInput("bad selector!"), "invalid");
});
