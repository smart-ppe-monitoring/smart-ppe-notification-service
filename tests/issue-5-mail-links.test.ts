import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mailConfig } from "../src/config/mail.config";
import { MailService } from "../src/common/services/mail.service";

describe("Issue #5: deactivation link & Resend fallback sender", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("MF-1: deactivation email link points to FE route /verify-email/deactivate", () => {
    assert.ok(
      mailConfig.deactivationUrl.endsWith("/verify-email/deactivate"),
      mailConfig.deactivationUrl,
    );
  });

  it("Resend fallback sender uses Smart PPE branding when MAIL_FROM is not a verified domain", async () => {
    const originalKey = process.env.RESEND_API_KEY;
    const originalFrom = mailConfig.from;
    process.env.RESEND_API_KEY = "re_test_key";
    (mailConfig as any).from = "smartppe.alerts@gmail.com";
    let sentFrom = "";
    globalThis.fetch = (async (_url: any, init: any) => {
      sentFrom = JSON.parse(init.body).from;
      return new Response("{}", { status: 200 });
    }) as any;
    try {
      await (new MailService() as any).sendViaResend({
        to: "x@y.z",
        subject: "s",
        html: "<p>h</p>",
      });
      assert.equal(sentFrom, "Smart PPE Monitoring <onboarding@resend.dev>");
    } finally {
      (mailConfig as any).from = originalFrom;
      if (originalKey === undefined) delete process.env.RESEND_API_KEY;
      else process.env.RESEND_API_KEY = originalKey;
    }
  });
});
