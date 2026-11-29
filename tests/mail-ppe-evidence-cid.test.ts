import { describe, it } from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns";
import { EventEmitter } from "node:events";
import https from "node:https";
import { envConfig } from "../src/config/env.config";
import { mailConfig } from "../src/config/mail.config";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import {
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  PPE_EVIDENCE_EMAIL_CID,
} from "../src/common/constants/notification.constant";
import {
  MailAttachment,
  MailService,
  PpeViolationAlertEmailData,
} from "../src/common/services/mail.service";
import { NotificationService } from "../src/modules/notification/notification.service";
import {
  createInternalEvidenceFetcher,
  InternalEvidenceAsset,
} from "../src/modules/zalo-bot/zalo-evidence.fetcher";

function makeTestAsset(
  fileName: string,
  bytes: number[] = [0xff, 0xd8, 0xff, 0xd9],
  mimeType: string = "image/jpeg",
): InternalEvidenceAsset {
  return {
    buffer: Buffer.from(bytes),
    mimeType,
    fileName,
  };
}

describe("Issue #4: M2M Evidence Preload & Inline CID for PPE Alert Emails", () => {
  const incidentId = "019447e1-aaaa-7000-8000-000000000101";
  const internalSnapshotPath =
    "/api/v1/evidences/11111111-1111-4111-8111-111111111111/download-url";
  const internalReferencePath =
    "/api/v1/incidents/evidences/22222222-2222-4222-8222-222222222222/download";

  describe("1. MailService Inline CID & Safe Image Rendering", () => {
    function createCapturingMailService() {
      const sentCalls: Array<{
        to: string;
        subject: string;
        html: string;
        from?: string;
        attachments?: MailAttachment[];
      }> = [];
      const service = new MailService();
      service.sendRaw = async (to, subject, html, from, attachments) => {
        sentCalls.push({ to, subject, html, from, attachments });
      };
      return { service, sentCalls };
    }

    it("embeds inline CID attachment when evidenceAsset is preloaded for internal evidenceUrl", async () => {
      const { service, sentCalls } = createCapturingMailService();
      const snapshotAsset = makeTestAsset("cam01-violation.jpg", [1, 2, 3, 4]);

      await service.sendPpeViolationAlertEmail("officer@ppe.local", {
        incidentId,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        cameraCode: "CAM-01",
        siteName: "Site A",
        evidenceUrl: internalSnapshotPath,
        evidenceAsset: snapshotAsset,
      });

      assert.strictEqual(sentCalls.length, 1);
      const call = sentCalls[0];
      assert.ok(
        call.html.includes(`src="cid:${PPE_EVIDENCE_EMAIL_CID.SNAPSHOT}"`),
        "HTML must use cid:ppe-evidence-snapshot",
      );
      assert.ok(
        !call.html.includes("/api/v1/"),
        "HTML must not leak relative internal /api/v1/ path",
      );
      assert.strictEqual(call.attachments?.length, 1);
      assert.deepStrictEqual(call.attachments?.[0], {
        filename: "cam01-violation.jpg",
        content: snapshotAsset.buffer,
        contentType: "image/jpeg",
        cid: PPE_EVIDENCE_EMAIL_CID.SNAPSHOT,
        contentDisposition: "inline",
      });
    });

    it("embeds both reference and snapshot CID attachments when both assets are preloaded", async () => {
      const { service, sentCalls } = createCapturingMailService();
      const snapshotAsset = makeTestAsset("violation.jpg", [10, 20, 30]);
      const referenceAsset = makeTestAsset("reference.png", [40, 50, 60], "image/png");

      await service.sendPpeViolationAlertEmail("officer@ppe.local", {
        incidentId,
        violationType: "NO_VEST",
        severity: NOTIFICATION_SEVERITY.CRITICAL,
        evidenceUrl: internalSnapshotPath,
        referenceEvidenceUrl: internalReferencePath,
        evidenceAsset: snapshotAsset,
        referenceEvidenceAsset: referenceAsset,
      });

      assert.strictEqual(sentCalls.length, 1);
      const call = sentCalls[0];
      assert.ok(
        call.html.includes(`src="cid:${PPE_EVIDENCE_EMAIL_CID.REFERENCE}"`),
      );
      assert.ok(
        call.html.includes(`src="cid:${PPE_EVIDENCE_EMAIL_CID.SNAPSHOT}"`),
      );
      assert.ok(!call.html.includes("/api/v1/"));
      assert.strictEqual(call.attachments?.length, 2);
      assert.deepStrictEqual(
        call.attachments?.map((a) => ({
          cid: a.cid,
          filename: a.filename,
          contentType: a.contentType,
          contentDisposition: a.contentDisposition,
        })),
        [
          {
            cid: PPE_EVIDENCE_EMAIL_CID.SNAPSHOT,
            filename: "violation.jpg",
            contentType: "image/jpeg",
            contentDisposition: "inline",
          },
          {
            cid: PPE_EVIDENCE_EMAIL_CID.REFERENCE,
            filename: "reference.png",
            contentType: "image/png",
            contentDisposition: "inline",
          },
        ],
      );
    });

    it("deduplicates attachment when snapshot and reference reuse the exact same preloaded asset", async () => {
      const { service, sentCalls } = createCapturingMailService();
      const sharedAsset = makeTestAsset("shared.jpg", [7, 8, 9]);

      await service.sendPpeViolationAlertEmail("officer@ppe.local", {
        incidentId,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        evidenceUrl: internalSnapshotPath,
        referenceEvidenceUrl: internalSnapshotPath,
        evidenceAsset: sharedAsset,
        referenceEvidenceAsset: sharedAsset,
      });

      assert.strictEqual(sentCalls.length, 1);
      assert.strictEqual(sentCalls[0].attachments?.length, 1);
      assert.strictEqual(
        sentCalls[0].attachments?.[0].cid,
        PPE_EVIDENCE_EMAIL_CID.SNAPSHOT,
      );
      assert.ok(
        sentCalls[0].html.includes(`src="cid:${PPE_EVIDENCE_EMAIL_CID.SNAPSHOT}"`),
      );
    });

    it("never renders broken <img src='/api/v1/...'> when M2M fetch fails (null or omitted asset)", async () => {
      const { service, sentCalls } = createCapturingMailService();

      for (const payload of [
        {
          incidentId,
          violationType: "NO_HELMET",
          severity: NOTIFICATION_SEVERITY.HIGH,
          evidenceUrl: internalSnapshotPath,
          evidenceAsset: null,
        },
        {
          incidentId,
          violationType: "NO_VEST",
          severity: NOTIFICATION_SEVERITY.HIGH,
          evidenceUrl: internalReferencePath,
          referenceEvidenceUrl: internalSnapshotPath,
        },
      ] satisfies PpeViolationAlertEmailData[]) {
        await service.sendPpeViolationAlertEmail("officer@ppe.local", payload);
      }

      assert.strictEqual(sentCalls.length, 2);
      for (const call of sentCalls) {
        assert.ok(!call.html.includes("<img"), "Must not render broken <img> tag");
        assert.ok(!call.html.includes("/api/v1/"), "Must not leak /api/v1/ URL");
        assert.ok(
          call.html.includes("Smart PPE Monitoring"),
          "Should include safe fallback guidance",
        );
        assert.strictEqual(call.attachments, undefined);
      }
    });

    it("never renders private MinIO internal URL in <img> when asset fetch fails", async () => {
      const { service, sentCalls } = createCapturingMailService();

      await service.sendPpeViolationAlertEmail("officer@ppe.local", {
        incidentId,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        evidenceUrl: "http://ppe-minio:9000/ppe-evidences/snap.jpg",
        evidenceAsset: null,
      });

      assert.strictEqual(sentCalls.length, 1);
      assert.ok(!sentCalls[0].html.includes("<img"));
      assert.ok(!sentCalls[0].html.includes("ppe-minio"));
      assert.strictEqual(sentCalls[0].attachments, undefined);
    });

    it("preserves public HTTPS <img> URLs when no preloaded asset is provided", async () => {
      const { service, sentCalls } = createCapturingMailService();
      const publicUrl = "https://cdn.example.com/evidences/snap.jpg";
      const publicRefUrl = "https://cdn.example.com/evidences/ref.jpg";

      await service.sendPpeViolationAlertEmail("officer@ppe.local", {
        incidentId,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        evidenceUrl: publicUrl,
        referenceEvidenceUrl: publicRefUrl,
      });

      assert.strictEqual(sentCalls.length, 1);
      assert.ok(sentCalls[0].html.includes(`src="${publicUrl}"`));
      assert.ok(sentCalls[0].html.includes(`src="${publicRefUrl}"`));
      assert.strictEqual(sentCalls[0].attachments, undefined);
    });

    it("renders partial success (only referenceAsset loaded, snapshot failed) cleanly without broken snapshot <img>", async () => {
      const { service, sentCalls } = createCapturingMailService();
      const refAsset = makeTestAsset("ref.jpg", [5, 6, 7]);

      await service.sendPpeViolationAlertEmail("officer@ppe.local", {
        incidentId,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        evidenceUrl: internalSnapshotPath,
        referenceEvidenceUrl: internalReferencePath,
        evidenceAsset: null,
        referenceEvidenceAsset: refAsset,
      });

      assert.strictEqual(sentCalls.length, 1);
      const call = sentCalls[0];
      assert.ok(
        call.html.includes(`src="cid:${PPE_EVIDENCE_EMAIL_CID.REFERENCE}"`),
      );
      assert.ok(!call.html.includes("/api/v1/"));
      assert.strictEqual(call.attachments?.length, 1);
      assert.strictEqual(
        call.attachments?.[0].cid,
        PPE_EVIDENCE_EMAIL_CID.REFERENCE,
      );
    });

    it("passes inline CID attachments and HTML cid: src through Nodemailer transporter.sendMail", async () => {
      const sentPayloads: any[] = [];
      const mockTransporter = {
        sendMail: async (mail: any) => {
          sentPayloads.push(mail);
          return { messageId: "smtp-msg-1" };
        },
      } as any;

      const origUser = mailConfig.auth.user;
      const origPass = mailConfig.auth.pass;
      const origResendEnv = process.env.RESEND_API_KEY;
      const origResendCfg = envConfig.mail.resendApiKey;
      const origWebhookEnv = process.env.MAIL_WEBHOOK_URL;
      const origWebhookCfg = envConfig.mail.webhookUrl;

      try {
        mailConfig.auth.user = "smtp-user@example.com";
        mailConfig.auth.pass = "smtp-pass";
        delete process.env.RESEND_API_KEY;
        envConfig.mail.resendApiKey = "";
        delete process.env.MAIL_WEBHOOK_URL;
        envConfig.mail.webhookUrl = "";

        const service = new MailService(mockTransporter);
        const snapshotAsset = makeTestAsset("snap.jpg", [0xff, 0xd8, 0xff, 0xd9]);

        await service.sendPpeViolationAlertEmail("safety@example.com", {
          incidentId,
          violationType: "NO_HELMET",
          severity: NOTIFICATION_SEVERITY.CRITICAL,
          evidenceUrl: internalSnapshotPath,
          evidenceAsset: snapshotAsset,
        });

        assert.strictEqual(sentPayloads.length, 1);
        assert.ok(
          sentPayloads[0].html.includes(
            `src="cid:${PPE_EVIDENCE_EMAIL_CID.SNAPSHOT}"`,
          ),
        );
        assert.strictEqual(sentPayloads[0].attachments?.length, 1);
        assert.deepStrictEqual(sentPayloads[0].attachments[0], {
          filename: "snap.jpg",
          content: snapshotAsset.buffer,
          contentType: "image/jpeg",
          cid: PPE_EVIDENCE_EMAIL_CID.SNAPSHOT,
          contentDisposition: "inline",
        });
      } finally {
        mailConfig.auth.user = origUser;
        mailConfig.auth.pass = origPass;
        if (origResendEnv === undefined) delete process.env.RESEND_API_KEY;
        else process.env.RESEND_API_KEY = origResendEnv;
        envConfig.mail.resendApiKey = origResendCfg;
        if (origWebhookEnv === undefined) delete process.env.MAIL_WEBHOOK_URL;
        else process.env.MAIL_WEBHOOK_URL = origWebhookEnv;
        envConfig.mail.webhookUrl = origWebhookCfg;
      }
    });

    it("formats base64 attachments with content_id and content_type for Resend REST API", async () => {
      const origResendEnv = process.env.RESEND_API_KEY;
      const origFetch = globalThis.fetch;
      const resendRequests: Array<{ url: string; body: any }> = [];

      try {
        process.env.RESEND_API_KEY = "re_test_api_key_123";
        globalThis.fetch = (async (input: string | URL, init?: RequestInit) => {
          resendRequests.push({
            url: String(input),
            body: init?.body ? JSON.parse(String(init.body)) : null,
          });
          return new Response(JSON.stringify({ id: "resend-1" }), {
            status: 200,
          });
        }) as typeof fetch;

        const service = new MailService();
        const asset = makeTestAsset("snap.png", [1, 2, 3, 4], "image/png");

        await service.sendPpeViolationAlertEmail("safety@example.com", {
          incidentId,
          violationType: "NO_VEST",
          severity: NOTIFICATION_SEVERITY.HIGH,
          evidenceUrl: internalSnapshotPath,
          evidenceAsset: asset,
        });

        assert.strictEqual(resendRequests.length, 1);
        assert.strictEqual(
          resendRequests[0].url,
          "https://api.resend.com/emails",
        );
        assert.deepStrictEqual(resendRequests[0].body.attachments, [
          {
            filename: "snap.png",
            content: asset.buffer.toString("base64"),
            content_type: "image/png",
            content_id: PPE_EVIDENCE_EMAIL_CID.SNAPSHOT,
          },
        ]);
      } finally {
        if (origResendEnv === undefined) delete process.env.RESEND_API_KEY;
        else process.env.RESEND_API_KEY = origResendEnv;
        globalThis.fetch = origFetch;
      }
    });
  });

  describe("2. NotificationService Shared M2M Evidence Preload", () => {
    const user1 = "019447e1-bbbb-7000-8000-000000000001";
    const user2 = "019447e1-bbbb-7000-8000-000000000002";
    const user3 = "019447e1-bbbb-7000-8000-000000000003";

    function createBaseService(options: {
      evidenceFetcher: any;
      mailService?: any;
      zaloBindings?: any[];
      zaloDispatches?: any[];
      emailCalls?: Array<{ to: string; data: any }>;
      zaloPrefs?: any[];
    }) {
      const emailCalls = options.emailCalls || [];
      const zaloDispatches = options.zaloDispatches || [];

      const mockRepo = {
        createManyNotifications: async (rows: any[]) => ({ count: rows.length }),
        findPreferencesByUserIds: async () => [
          {
            userId: user1,
            channel: NOTIFICATION_CHANNEL.EMAIL,
            enabled: true,
            severityThreshold: NOTIFICATION_SEVERITY.HIGH,
          },
          {
            userId: user2,
            channel: NOTIFICATION_CHANNEL.EMAIL,
            enabled: true,
            severityThreshold: NOTIFICATION_SEVERITY.HIGH,
          },
          {
            userId: user3,
            channel: NOTIFICATION_CHANNEL.EMAIL,
            enabled: true,
            severityThreshold: NOTIFICATION_SEVERITY.HIGH,
          },
          ...(options.zaloPrefs || []),
        ],
      };

      const mail = options.mailService || {
        sendPpeViolationAlertEmail: async (to: string, data: any) => {
          emailCalls.push({ to, data });
        },
      };

      const zaloBot = {
        isConfigured: () => true,
        findBindingByUserId: async () => null,
        findBindingsByUserIds: async () => options.zaloBindings || [],
        dispatchPpeViolationAlert: async (chatId: string, data: any) => {
          zaloDispatches.push({ chatId, data });
          return { method: "sendPhoto" as const, messageId: `z-${chatId}` };
        },
        dispatchGenericMessage: async () => ({
          method: "sendMessage" as const,
        }),
      };

      const service = new NotificationService(
        mockRepo as any,
        mail as any,
        { sendToUser: () => {} } as any,
        undefined,
        {
          getIncidentById: async (id: string) => ({
            id,
            siteId: "019447e1-cccc-7000-8000-000000000001",
          }),
        },
        {
          getIncidentRecipients: async () => [
            { id: user1, email: "u1@ppe.local" },
            { id: user2, email: "u2@ppe.local" },
            { id: user3, email: "u3@ppe.local" },
          ],
        },
        { isFeatureEnabled: async () => true },
        zaloBot,
        options.evidenceFetcher,
      );

      return { service, emailCalls, zaloDispatches };
    }

    it("preloads internal evidenceUrl and referenceEvidenceUrl once across 3 email recipients", async () => {
      const fetchCalls: Array<{ url: string; incidentId?: string }> = [];
      const snapAsset = makeTestAsset("snap.jpg", [1, 1, 1]);
      const refAsset = makeTestAsset("ref.jpg", [2, 2, 2]);

      const { service, emailCalls } = createBaseService({
        evidenceFetcher: async (url: string, incId?: string) => {
          fetchCalls.push({ url, incidentId: incId });
          if (url === internalSnapshotPath) return snapAsset;
          if (url === internalReferencePath) return refAsset;
          return null;
        },
      });

      await service.dispatchIncidentNotification({
        incidentId,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.CRITICAL,
        evidenceUrl: internalSnapshotPath,
        referenceEvidenceUrl: internalReferencePath,
        recipientUserIds: [user1, user2, user3],
        recipientEmails: {
          [user1]: "u1@ppe.local",
          [user2]: "u2@ppe.local",
          [user3]: "u3@ppe.local",
        },
      });

      assert.strictEqual(fetchCalls.length, 2);
      assert.strictEqual(emailCalls.length, 3);
      for (const call of emailCalls) {
        assert.strictEqual(call.data.evidenceAsset, snapAsset);
        assert.strictEqual(call.data.referenceEvidenceAsset, refAsset);
      }
    });

    it("shares a single M2M preload between Email and Zalo Bot across multiple recipients", async () => {
      const fetchCalls: string[] = [];
      const snapAsset = makeTestAsset("shared-snap.jpg", [9, 8, 7]);
      const refAsset = makeTestAsset("shared-ref.jpg", [6, 5, 4]);

      const { service, emailCalls, zaloDispatches } = createBaseService({
        evidenceFetcher: async (url: string) => {
          fetchCalls.push(url);
          return url === internalSnapshotPath ? snapAsset : refAsset;
        },
        zaloPrefs: [
          {
            userId: user1,
            channel: NOTIFICATION_CHANNEL.ZALO_BOT,
            enabled: true,
            severityThreshold: NOTIFICATION_SEVERITY.HIGH,
          },
          {
            userId: user2,
            channel: NOTIFICATION_CHANNEL.ZALO_BOT,
            enabled: true,
            severityThreshold: NOTIFICATION_SEVERITY.HIGH,
          },
        ],
        zaloBindings: [
          {
            id: "b1",
            userId: user1,
            chatId: "chat-1",
            chatType: "PRIVATE",
            zaloUserId: "z1",
            displayName: "U1",
            linkedAt: new Date(),
            updatedAt: new Date(),
          },
          {
            id: "b2",
            userId: user2,
            chatId: "chat-2",
            chatType: "PRIVATE",
            zaloUserId: "z2",
            displayName: "U2",
            linkedAt: new Date(),
            updatedAt: new Date(),
          },
        ],
      });

      await service.dispatchIncidentNotification({
        incidentId,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.CRITICAL,
        evidenceUrl: internalSnapshotPath,
        referenceEvidenceUrl: internalReferencePath,
        recipientUserIds: [user1, user2],
        recipientEmails: {
          [user1]: "u1@ppe.local",
          [user2]: "u2@ppe.local",
        },
      });

      assert.strictEqual(
        fetchCalls.filter((u) => u === internalSnapshotPath).length,
        1,
        "Snapshot evidence must be fetched once across both Email and Zalo Bot",
      );
      assert.strictEqual(
        fetchCalls.filter((u) => u === internalReferencePath).length,
        1,
      );
      assert.strictEqual(emailCalls.length, 2);
      assert.strictEqual(zaloDispatches.length, 2);
      assert.strictEqual(emailCalls[0].data.evidenceAsset, snapAsset);
      assert.strictEqual(zaloDispatches[0].data.preloadedAsset, snapAsset);
      assert.strictEqual(zaloDispatches[1].data.preloadedAsset, snapAsset);
    });

    it("fetches only once when evidenceUrl and referenceEvidenceUrl point to the same internal path", async () => {
      let fetchCount = 0;
      const sharedAsset = makeTestAsset("same.jpg");

      const { service, emailCalls } = createBaseService({
        evidenceFetcher: async () => {
          fetchCount++;
          return sharedAsset;
        },
      });

      await service.dispatchIncidentNotification({
        incidentId,
        violationType: "NO_VEST",
        severity: NOTIFICATION_SEVERITY.HIGH,
        evidenceUrl: internalSnapshotPath,
        referenceEvidenceUrl: internalSnapshotPath,
        recipientUserIds: [user1, user2],
        recipientEmails: {
          [user1]: "u1@ppe.local",
          [user2]: "u2@ppe.local",
        },
      });

      assert.strictEqual(fetchCount, 1);
      assert.strictEqual(emailCalls.length, 2);
      assert.strictEqual(emailCalls[0].data.evidenceAsset, sharedAsset);
      assert.strictEqual(emailCalls[0].data.referenceEvidenceAsset, sharedAsset);
    });

    it("passes null assets on M2M fetch failure so Email omits broken <img> and Zalo falls back cleanly", async () => {
      const { service, emailCalls, zaloDispatches } = createBaseService({
        evidenceFetcher: async () => null,
        zaloPrefs: [
          {
            userId: user1,
            channel: NOTIFICATION_CHANNEL.ZALO_BOT,
            enabled: true,
            severityThreshold: NOTIFICATION_SEVERITY.HIGH,
          },
        ],
        zaloBindings: [
          {
            id: "b1",
            userId: user1,
            chatId: "chat-1",
            chatType: "PRIVATE",
            zaloUserId: "z1",
            displayName: "U1",
            linkedAt: new Date(),
            updatedAt: new Date(),
          },
        ],
      });

      await service.dispatchIncidentNotification({
        incidentId,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.CRITICAL,
        evidenceUrl: internalSnapshotPath,
        recipientUserIds: [user1],
        recipientEmails: { [user1]: "u1@ppe.local" },
      });

      assert.strictEqual(emailCalls.length, 1);
      assert.strictEqual(emailCalls[0].data.evidenceAsset, null);
      assert.strictEqual(zaloDispatches.length, 1);
      assert.strictEqual(zaloDispatches[0].data.preloadedAsset, null);
    });

    it("does not invoke M2M fetcher for public HTTPS evidence URLs", async () => {
      let fetchCount = 0;
      const publicUrl = "https://cdn.example.com/evidences/public.jpg";
      const origLookup = dns.promises.lookup;
      const origHttpsRequest = https.request;

      (dns.promises as any).lookup = async () => [
        { address: "93.184.216.34", family: 4 },
      ];
      (https as any).request = (_opts: any, cb?: (res: any) => void) => {
        const req = new EventEmitter() as any;
        req.setTimeout = () => req;
        req.destroy = () => req;
        req.end = () => {
          const res = new EventEmitter() as any;
          res.statusCode = 200;
          res.headers = {};
          res.resume = () => {};
          cb?.(res);
        };
        return req;
      };

      try {
        const { service, emailCalls } = createBaseService({
          evidenceFetcher: async () => {
            fetchCount++;
            return null;
          },
        });

        await service.dispatchIncidentNotification({
          incidentId,
          violationType: "NO_HELMET",
          severity: NOTIFICATION_SEVERITY.HIGH,
          evidenceUrl: publicUrl,
          recipientUserIds: [user1],
          recipientEmails: { [user1]: "u1@ppe.local" },
        });

        assert.strictEqual(fetchCount, 0);
        assert.strictEqual(emailCalls.length, 1);
        assert.strictEqual(emailCalls[0].data.evidenceUrl, publicUrl);
        assert.strictEqual(emailCalls[0].data.evidenceAsset, undefined);
      } finally {
        (dns.promises as any).lookup = origLookup;
        (https as any).request = origHttpsRequest;
      }
    });

    it("end-to-end wiring: NotificationService + MailService + createInternalEvidenceFetcher sends M2M request and inline CID email", async () => {
      const origIncidentUrl = (envConfig.incident as { serviceUrl: string })
        .serviceUrl;
      const origInternalToken = (
        envConfig.internalService as { token: string }
      ).token;
      const origUser = mailConfig.auth.user;
      const origPass = mailConfig.auth.pass;
      const origResendEnv = process.env.RESEND_API_KEY;
      const origResendCfg = envConfig.mail.resendApiKey;
      const origWebhookEnv = process.env.MAIL_WEBHOOK_URL;
      const origWebhookCfg = envConfig.mail.webhookUrl;

      const m2mRequests: Array<{ url: string; headers: any }> = [];
      const smtpSent: any[] = [];
      const imageBytes = Uint8Array.from([0xff, 0xd8, 0xff, 0xd9]);

      try {
        (envConfig.incident as { serviceUrl: string }).serviceUrl =
          "http://incident-service:8893";
        (envConfig.internalService as { token: string }).token =
          "m2m-secret-token-123";
        mailConfig.auth.user = "smtp-user@example.com";
        mailConfig.auth.pass = "smtp-pass";
        delete process.env.RESEND_API_KEY;
        envConfig.mail.resendApiKey = "";
        delete process.env.MAIL_WEBHOOK_URL;
        envConfig.mail.webhookUrl = "";

        const fetcher = createInternalEvidenceFetcher((async (
          input: string | URL,
          init?: RequestInit,
        ) => {
          m2mRequests.push({
            url: String(input),
            headers: init?.headers,
          });
          return new Response(imageBytes, {
            status: 200,
            headers: {
              "content-type": "image/jpeg",
              "x-evidence-filename": "e2e-snap.jpg",
            },
          });
        }) as typeof fetch);

        const realMailService = new MailService({
          sendMail: async (mail: any) => {
            smtpSent.push(mail);
            return { messageId: "e2e-msg-1" };
          },
        } as any);

        const { service } = createBaseService({
          evidenceFetcher: fetcher,
          mailService: realMailService,
        });

        await service.dispatchIncidentNotification({
          incidentId,
          violationType: "NO_HELMET",
          severity: NOTIFICATION_SEVERITY.CRITICAL,
          evidenceUrl: internalSnapshotPath,
          recipientUserIds: [user1, user2],
          recipientEmails: {
            [user1]: "officer1@example.com",
            [user2]: "officer2@example.com",
          },
        });

        assert.strictEqual(m2mRequests.length, 1);
        assert.strictEqual(
          m2mRequests[0].url,
          `http://incident-service:8893/api/v1/incidents/internal/evidences/11111111-1111-4111-8111-111111111111/content?incidentId=${incidentId}`,
        );
        assert.strictEqual(
          m2mRequests[0].headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN],
          "m2m-secret-token-123",
        );

        // Allow fire-and-forget async sendPpeViolationAlertEmail promises to settle
        await new Promise((r) => setTimeout(r, 20));

        assert.strictEqual(smtpSent.length, 2);
        for (const mail of smtpSent) {
          assert.ok(
            mail.html.includes(`src="cid:${PPE_EVIDENCE_EMAIL_CID.SNAPSHOT}"`),
          );
          assert.ok(!mail.html.includes("/api/v1/"));
          assert.strictEqual(mail.attachments?.length, 1);
          assert.strictEqual(mail.attachments[0].filename, "e2e-snap.jpg");
          assert.strictEqual(
            mail.attachments[0].cid,
            PPE_EVIDENCE_EMAIL_CID.SNAPSHOT,
          );
          assert.strictEqual(mail.attachments[0].contentDisposition, "inline");
        }
      } finally {
        (envConfig.incident as { serviceUrl: string }).serviceUrl =
          origIncidentUrl;
        (envConfig.internalService as { token: string }).token =
          origInternalToken;
        mailConfig.auth.user = origUser;
        mailConfig.auth.pass = origPass;
        if (origResendEnv === undefined) delete process.env.RESEND_API_KEY;
        else process.env.RESEND_API_KEY = origResendEnv;
        envConfig.mail.resendApiKey = origResendCfg;
        if (origWebhookEnv === undefined) delete process.env.MAIL_WEBHOOK_URL;
        else process.env.MAIL_WEBHOOK_URL = origWebhookEnv;
        envConfig.mail.webhookUrl = origWebhookCfg;
      }
    });
  });
});
