import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EmailTemplateService } from "../src/common/services/email-template.service";
import { MailService } from "../src/common/services/mail.service";
import { NotificationService } from "../src/modules/notification/notification.service";
import { NotificationRepository } from "../src/modules/notification/notification.repository";
import { notificationRepository } from "../src/modules/notification/notification.repository";
import { SseManagerService } from "../src/common/services/sse-manager.service";
import {
  EMAIL_TEMPLATE_KEY,
  NOTIFICATION_CHANNEL,
  NOTIFICATION_TEMPLATE_STATUS,
} from "../src/common/constants/notification.constant";
import { envConfig } from "../src/config/env.config";

describe("NOTIF-P1-01 Email HTML Injection, Subject Double-Escape & Webhook Secret Leak Prevention", () => {
  it("NotificationService.send() escapes HTML in email body and strips CR/LF from email subject", async () => {
    const sentEmails: Array<{ to: string; subject: string; html: string }> = [];
    const createdRecords: any[] = [];
    const ssePayloads: any[] = [];

    const service = new NotificationService(
      {
        createManyNotifications: async (records: any[]) => {
          createdRecords.push(...records);
          return { count: records.length };
        },
      } as unknown as NotificationRepository,
      {
        sendRaw: async (to: string, subject: string, html: string) => {
          sentEmails.push({ to, subject, html });
        },
      } as unknown as MailService,
      {
        sendToUser: (_uid: string, payload: any) => {
          ssePayloads.push(payload);
        },
      } as unknown as SseManagerService,
      new EmailTemplateService(),
      undefined,
      undefined,
      { isFeatureEnabled: async () => true },
    );

    const maliciousTitle = "Cảnh báo & Tin khẩn\r\nBcc: attacker@evil.com";
    const maliciousContent =
      'Phát hiện <script>alert(1)</script> & <img src=x onerror="fetch()">\nDòng thứ 2';

    await service.send({
      userIds: ["018f3a2b-c4d5-7e8f-9a0b-1c2d3e4f5a61"],
      channels: [NOTIFICATION_CHANNEL.EMAIL, NOTIFICATION_CHANNEL.IN_APP],
      title: maliciousTitle,
      content: maliciousContent,
      recipientEmail: "safety@smartsite.vn",
    } as any);

    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].to, "safety@smartsite.vn");
    assert.equal(sentEmails[0].subject, "Cảnh báo & Tin khẩn Bcc: attacker@evil.com");
    assert.ok(!/[\r\n]/.test(sentEmails[0].subject));

    assert.equal(sentEmails[0].html.includes("<script>"), false);
    assert.equal(sentEmails[0].html.includes("<img "), false);
    assert.match(
      sentEmails[0].html,
      /<p>Phát hiện &lt;script&gt;alert\(1\)&lt;\/script&gt; &amp; &lt;img src=x onerror=&quot;fetch\(\)&quot;&gt;<br\/>Dòng thứ 2<\/p>/,
    );
    // Title should be escaped exactly once inside baseLayout (no &amp;amp;)
    assert.match(sentEmails[0].html, /Cảnh báo &amp; Tin khẩn Bcc: attacker@evil\.com/);
    assert.equal(sentEmails[0].html.includes("&amp;amp;"), false);

    // Plain-text channels keep raw content
    assert.equal(ssePayloads.length, 1);
    assert.equal(createdRecords.length, 2);
  });

  it("EmailTemplateService.renderAsync() does not double-escape subject and strips CR/LF", async () => {
    const templateService = new EmailTemplateService();
    const origFind = notificationRepository.findTemplateByCode;
    (notificationRepository as any).findTemplateByCode = async () => ({
      id: "tpl-1",
      code: "CUSTOM_ALERT",
      name: "Thông báo",
      status: NOTIFICATION_TEMPLATE_STATUS.ACTIVE,
      subjectTemplate: "Cảnh báo {{siteName}}\r\nBcc: evil@example.com",
      contentTemplate: "<p>Chi tiết tại {{siteName}}</p>",
    });

    try {
      const rendered = await templateService.renderAsync("CUSTOM_ALERT", {
        siteName: 'Site A & "Zone <1>"',
      });

      assert.equal(
        rendered.subject,
        'Cảnh báo Site A & "Zone <1>" Bcc: evil@example.com',
      );
      assert.equal(rendered.html.includes("&amp;amp;"), false);
      assert.match(
        rendered.html,
        /<h2[^>]*>Cảnh báo Site A &amp; &quot;Zone &lt;1&gt;&quot; Bcc: evil@example\.com<\/h2>/,
      );
      assert.match(
        rendered.html,
        /<p>Chi tiết tại Site A &amp; &quot;Zone &lt;1&gt;&quot;<\/p>/,
      );
    } finally {
      (notificationRepository as any).findTemplateByCode = origFind;
    }
  });

  it("EmailTemplateService.activitySummaryDigest() escapes period, startDate, and endDate", () => {
    const templateService = new EmailTemplateService();
    const result = templateService.render(EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST, {
      period: '<script>evil()</script>\r\nInject',
      startDate: '<img src=x onerror="alert(1)">',
      endDate: '2026-12-03 & "Today"',
      newUsersCount: 5,
    });

    assert.ok(!/[\r\n]/.test(result.subject));
    assert.equal(result.html.includes("<script>evil"), false);
    assert.equal(result.html.includes("<img src=x"), false);
    assert.match(result.html, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/);
    assert.match(result.html, /2026-12-03 &amp; &quot;Today&quot;/);
    assert.match(result.html, /&lt;script&gt;evil\(\)&lt;\/script&gt;/);
  });

  it("MailService.sendViaWebhook() never falls back to GATEWAY_INTERNAL_SECRET or ENCRYPTION_KEY when MAIL_WEBHOOK_SECRET is empty", async () => {
    const mailService = new MailService();
    let interceptedHeaders: Record<string, string> = {};
    let interceptedBody = "";

    const origFetch = global.fetch;
    const origWebhookUrl = process.env.MAIL_WEBHOOK_URL;
    const origWebhookSecret = process.env.MAIL_WEBHOOK_SECRET;
    const mutableEnvMail = envConfig.mail as { webhookSecret: string; webhookUrl: string };
    const origEnvWebhookSecret = mutableEnvMail.webhookSecret;
    const origEnvWebhookUrl = mutableEnvMail.webhookUrl;

    process.env.MAIL_WEBHOOK_URL = "https://webhook.example.test/relay";
    delete process.env.MAIL_WEBHOOK_SECRET;
    mutableEnvMail.webhookSecret = "";
    mutableEnvMail.webhookUrl = "https://webhook.example.test/relay";

    (global as any).fetch = async (_url: string, init: any) => {
      interceptedHeaders = init.headers;
      interceptedBody = init.body;
      return { ok: true, status: 200, text: async () => "OK" };
    };

    try {
      await (mailService as any).sendViaWebhook({
        to: "user@example.com",
        subject: "No secret test",
        html: "<p>Hello</p>",
      });

      assert.equal(interceptedHeaders["Authorization"], undefined);
      assert.equal(interceptedHeaders["X-Webhook-Signature"], undefined);
      assert.equal(interceptedHeaders["X-Webhook-Timestamp"], undefined);

      // When MAIL_WEBHOOK_SECRET is explicitly set, sign with that secret only
      process.env.MAIL_WEBHOOK_SECRET = "explicit-webhook-secret-999";
      await (mailService as any).sendViaWebhook({
        to: "user@example.com",
        subject: "With secret test",
        html: "<p>Hello</p>",
      });

      const expectedSig = crypto
        .createHmac("sha256", "explicit-webhook-secret-999")
        .update(interceptedBody)
        .digest("hex");
      assert.equal(
        interceptedHeaders["Authorization"],
        "Bearer explicit-webhook-secret-999",
      );
      assert.equal(interceptedHeaders["X-Webhook-Signature"], expectedSig);
    } finally {
      global.fetch = origFetch;
      mutableEnvMail.webhookSecret = origEnvWebhookSecret;
      mutableEnvMail.webhookUrl = origEnvWebhookUrl;
      if (origWebhookUrl === undefined) {
        delete process.env.MAIL_WEBHOOK_URL;
      } else {
        process.env.MAIL_WEBHOOK_URL = origWebhookUrl;
      }
      if (origWebhookSecret === undefined) {
        delete process.env.MAIL_WEBHOOK_SECRET;
      } else {
        process.env.MAIL_WEBHOOK_SECRET = origWebhookSecret;
      }
    }
  });
});
