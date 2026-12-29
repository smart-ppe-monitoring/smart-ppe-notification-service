import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  NOTIFICATION_STATUS,
  WEBHOOK_SIGNATURE_HEADER,
  WEBHOOK_TIMESTAMP_HEADER,
} from "../src/common/constants/notification.constant";
import { FEATURE_FLAGS } from "../src/common/constants/system-config.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";
import { verifyHmacSignature } from "../src/common/helpers/crypto.helper";
import { EmailTemplateService } from "../src/common/services/email-template.service";
import { MailService } from "../src/common/services/mail.service";
import { SseManagerService } from "../src/common/services/sse-manager.service";
import {
  ChannelDispatchPayload,
  ChannelProviderRegistry,
  EmailChannelProvider,
  INotificationChannelProvider,
  InAppChannelProvider,
  WebhookChannelProvider,
  ZaloBotChannelProvider,
  channelProviderRegistry,
  createDefaultChannelProviderRegistry,
} from "../src/modules/notification/providers";
import {
  NotificationService,
  notificationService,
} from "../src/modules/notification/notification.service";
import { NotificationRepository } from "../src/modules/notification/notification.repository";
import {
  createAlertRoutingRuleSchema,
  dispatchIncidentNotificationSchema,
  sendNotificationSchema,
} from "../src/modules/notification/notification.validation";

const USER_1 = "01950000-0000-7000-8000-000000000101";
const USER_2 = "01950000-0000-7000-8000-000000000102";
const INCIDENT_1 = "01950000-0000-7000-8000-000000000201";
const SITE_1 = "01950000-0000-7000-8000-000000000301";

describe("Phase 4 (M2): Channel Provider Plugin Architecture", () => {
  describe("1. ChannelProviderRegistry operations", () => {
    it("supports register, has, get, listChannels, and unregister with case-insensitive keys", () => {
      const registry = new ChannelProviderRegistry();
      const customProvider: INotificationChannelProvider = {
        channel: "telegram",
        dispatch: async () => ({ channel: "TELEGRAM", status: "SENT" }),
      };

      registry.register(customProvider);
      assert.equal(registry.has("TELEGRAM"), true);
      assert.equal(registry.has("telegram"), true);
      assert.equal(registry.get("TELEGRAM"), customProvider);
      assert.deepEqual(registry.listChannels(), ["TELEGRAM"]);

      assert.equal(registry.unregister("telegram"), true);
      assert.equal(registry.has("TELEGRAM"), false);
      assert.equal(registry.get("TELEGRAM"), undefined);
    });

    it("createDefaultChannelProviderRegistry wires IN_APP, WEB, EMAIL, ZALO_BOT, and WEBHOOK", () => {
      const reg = createDefaultChannelProviderRegistry();
      for (const ch of [
        NOTIFICATION_CHANNEL.IN_APP,
        NOTIFICATION_CHANNEL.WEB,
        NOTIFICATION_CHANNEL.EMAIL,
        NOTIFICATION_CHANNEL.ZALO_BOT,
        NOTIFICATION_CHANNEL.WEBHOOK,
      ]) {
        assert.equal(reg.has(ch), true, `Missing built-in provider for ${ch}`);
      }
    });
  });

  describe("2. Built-in Channel Providers", () => {
    it("InAppChannelProvider dispatches both generic and incident SSE events", async () => {
      const events: Array<{ userId: string; event: any }> = [];
      const sse = {
        sendToUser: (userId: string, event: any) => {
          events.push({ userId, event });
        },
      } as unknown as SseManagerService;

      const provider = new InAppChannelProvider(sse);
      const res1 = await provider.dispatch({
        notificationId: "n-1",
        userId: USER_1,
        title: "System Info",
        content: "Hello",
        severity: NOTIFICATION_SEVERITY.NORMAL,
        channel: NOTIFICATION_CHANNEL.IN_APP,
      });
      assert.equal(res1.status, "SENT");
      assert.equal(events[0].event.type, "notification:new");

      const res2 = await provider.dispatch({
        notificationId: "n-2",
        userId: USER_1,
        incidentId: INCIDENT_1,
        title: "PPE Alert",
        content: "No helmet",
        severity: NOTIFICATION_SEVERITY.HIGH,
        channel: NOTIFICATION_CHANNEL.IN_APP,
        incidentAlert: {
          incidentId: INCIDENT_1,
          violationType: "NO_HELMET",
          ruleCategory: "PPE",
          displayName: "Thiếu mũ bảo hộ",
          severity: NOTIFICATION_SEVERITY.HIGH,
          cameraCode: "CAM-01",
        },
      });
      assert.equal(res2.status, "SENT");
      assert.equal(events[1].event.type, "notification:ppe_violation");
      assert.equal(events[1].event.data.ruleCategory, "PPE");
    });

    it("EmailChannelProvider validates recipientEmail and forwards incidentAlert metadata", async () => {
      const calls: Array<{ method: string; args: any[] }> = [];
      const mockMail = {
        sendPpeViolationAlertEmail: async (...args: any[]) => {
          calls.push({ method: "incident", args });
        },
        sendRaw: async (...args: any[]) => {
          calls.push({ method: "raw", args });
        },
      } as unknown as MailService;

      const provider = new EmailChannelProvider(mockMail, new EmailTemplateService());

      assert.throws(
        () =>
          provider.validateRecipient({
            userId: USER_1,
            title: "Test",
            content: "Body",
            severity: "HIGH",
            channel: "EMAIL",
          }),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 400 &&
          err.code === ERROR_CODE.VALIDATION_ERROR,
      );

      const res = await provider.dispatch({
        userId: USER_1,
        recipientEmail: "safety@ppe.local",
        incidentId: INCIDENT_1,
        title: "Alert",
        content: "Body",
        severity: "CRITICAL",
        channel: "EMAIL",
        incidentAlert: {
          incidentId: INCIDENT_1,
          violationType: "FIRE_SMOKE",
          ruleCategory: "HAZARD",
          displayName: "Khói / Cháy",
          severity: "CRITICAL",
          zoneName: "Kho hóa chất",
          renderedSummary: "Phát hiện Khói / Cháy tại camera CAM-09 (Kho hóa chất)",
        },
      });
      assert.equal(res.status, "SENT");
      assert.equal(calls[0].method, "incident");
      assert.equal(calls[0].args[1].displayName, "Khói / Cháy");
      assert.equal(calls[0].args[1].zoneName, "Kho hóa chất");
    });

    it("ZaloBotChannelProvider validates binding and dispatches incident & generic messages", async () => {
      const zaloCalls: any[] = [];
      const provider = new ZaloBotChannelProvider({
        isConfigured: () => true,
        dispatchPpeViolationAlert: async (chatId, data) => {
          zaloCalls.push({ kind: "incident", chatId, data });
          return { method: "sendPhoto", messageId: "z-1" };
        },
        dispatchGenericMessage: async (chatId, params) => {
          zaloCalls.push({ kind: "generic", chatId, params });
          return { method: "sendMessage", messageId: "z-2" };
        },
      });

      assert.throws(
        () =>
          provider.validateRecipient({
            userId: USER_1,
            title: "Test",
            content: "Body",
            severity: "HIGH",
            channel: "ZALO_BOT",
          }),
        (err: any) => err instanceof AppError && err.statusCode === 400,
      );

      const res = await provider.dispatch({
        userId: USER_1,
        zaloChatId: "zalo-chat-123",
        title: "Alert",
        content: "Body",
        severity: "HIGH",
        channel: "ZALO_BOT",
        incidentAlert: {
          incidentId: INCIDENT_1,
          violationType: "NO_HELMET",
          severity: "HIGH",
          cameraCode: "CAM-02",
        },
      });
      assert.equal(res.status, "SENT");
      assert.equal(res.externalMessageId, "z-1");
      assert.equal(zaloCalls[0].chatId, "zalo-chat-123");
    });
  });

  describe("3. WebhookChannelProvider (SEC-27, SSRF Pinned-IP, HMAC-SHA256, Feature Flag)", () => {
    it("SEC-27: rejects missing webhook endpoint with 400 BAD_REQUEST", () => {
      const provider = new WebhookChannelProvider({ defaultUrl: "" });
      assert.throws(
        () =>
          provider.validateRecipient({
            userId: USER_1,
            title: "Test",
            content: "Body",
            severity: "HIGH",
            channel: NOTIFICATION_CHANNEL.WEBHOOK,
          }),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 400 &&
          err.code === ERROR_CODE.BAD_REQUEST,
      );
    });

    it("blocks SSRF private/loopback IPs, metadata IP, and DNS rebinding before any socket request", async () => {
      let postCalled = false;
      const provider = new WebhookChannelProvider({
        allowPrivate: false,
        dnsLookup: async (host) => {
          if (host === "rebind.example.com") {
            return [{ address: "10.0.0.42", family: 4 }];
          }
          return [{ address: "93.184.216.34", family: 4 }];
        },
        redirectChecker: async () => ({ status: 200, headers: {} }),
        httpPostImpl: async () => {
          postCalled = true;
          return { statusCode: 200, body: "ok" };
        },
        systemConfigCache: { isFeatureEnabled: async () => true },
      });

      for (const badUrl of [
        "http://127.0.0.1:8080/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://localhost/internal",
      ]) {
        assert.throws(
          () =>
            provider.validateRecipient({
              userId: USER_1,
              title: "T",
              content: "C",
              severity: "HIGH",
              channel: "WEBHOOK",
              webhookConfig: { url: badUrl },
            }),
          (err: any) => err instanceof AppError && err.statusCode === 400,
        );
      }

      const rebindRes = await provider.dispatch({
        userId: USER_1,
        title: "T",
        content: "C",
        severity: "HIGH",
        channel: "WEBHOOK",
        webhookConfig: { url: "https://rebind.example.com/hook" },
      });
      assert.equal(rebindRes.status, "FAILED");
      assert.equal(postCalled, false, "Must block DNS-rebound private IP before HTTP POST");
    });

    it("pins validated public IP, signs payload with HMAC-SHA256, and skips when WEBHOOKS_ENABLED=false", async () => {
      const sentRequests: Array<{
        pinnedIps: string[];
        headers: Record<string, string>;
        body: string;
      }> = [];
      let flagEnabled = true;

      const provider = new WebhookChannelProvider({
        allowPrivate: false,
        dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
        redirectChecker: async () => ({ status: 200, headers: {} }),
        httpPostImpl: async (params) => {
          sentRequests.push({
            pinnedIps: params.pinnedAddresses.map((a) => a.address),
            headers: params.headers,
            body: params.body,
          });
          return { statusCode: 202, body: "accepted" };
        },
        systemConfigCache: {
          isFeatureEnabled: async (key) =>
            key === FEATURE_FLAGS.WEBHOOKS_ENABLED ? flagEnabled : true,
        },
      });

      const secret = "whsec_super_secret_key_for_hmac_1234";
      const okRes = await provider.dispatch({
        notificationId: "n-wh-1",
        userId: USER_1,
        incidentId: INCIDENT_1,
        title: "Fire Alert",
        content: "Smoke detected",
        severity: "CRITICAL",
        channel: "WEBHOOK",
        webhookConfig: {
          url: "https://hooks.partner.example.com/ppe-alerts",
          secret,
        },
        incidentAlert: {
          incidentId: INCIDENT_1,
          violationType: "FIRE_SMOKE",
          ruleCategory: "HAZARD",
          severity: "CRITICAL",
        },
      });

      assert.equal(okRes.status, "SENT");
      assert.equal(sentRequests.length, 1);
      assert.deepEqual(sentRequests[0].pinnedIps, ["93.184.216.34"]);
      const sigHeader = sentRequests[0].headers[WEBHOOK_SIGNATURE_HEADER];
      assert.ok(sigHeader);
      assert.ok(sentRequests[0].headers[WEBHOOK_TIMESTAMP_HEADER]);
      assert.equal(
        verifyHmacSignature(sentRequests[0].body, sigHeader, secret, 300),
        true,
      );

      flagEnabled = false;
      const skippedRes = await provider.dispatch({
        userId: USER_1,
        title: "Blocked",
        content: "Flag off",
        severity: "HIGH",
        channel: "WEBHOOK",
        webhookConfig: { url: "https://hooks.partner.example.com/ppe-alerts" },
      });
      assert.equal(skippedRes.status, "SKIPPED");
      assert.equal(sentRequests.length, 1);
    });

    it("delivers real HTTP POST through pinned-IP socket against local test server when allowPrivate=true", async () => {
      const received: Array<{ headers: http.IncomingHttpHeaders; body: string }> = [];
      const server = http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          received.push({
            headers: req.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
          res.writeHead(200, { "content-type": "application/json" });
          res.end('{"ok":true}');
        });
      });

      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
      const { port } = server.address() as AddressInfo;

      try {
        const provider = new WebhookChannelProvider({
          allowPrivate: true,
          systemConfigCache: { isFeatureEnabled: async () => true },
        });
        const secret = "local_test_hmac_secret_999";
        const res = await provider.dispatch({
          userId: USER_1,
          incidentId: INCIDENT_1,
          title: "Local Webhook",
          content: "Payload test",
          severity: "HIGH",
          channel: "WEBHOOK",
          webhookConfig: {
            url: `http://127.0.0.1:${port}/webhook-receiver`,
            secret,
          },
        });
        assert.equal(res.status, "SENT");
        assert.equal(received.length, 1);
        const sig = String(received[0].headers["x-webhook-signature"] || "");
        assert.equal(verifyHmacSignature(received[0].body, sig, secret, 300), true);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    });
  });

  describe("4. Custom Plugin Extensibility Without Modifying NotificationService", () => {
    it("allows registering a custom TELEGRAM provider via registry and dispatching through send() and dispatchIncidentNotification()", async () => {
      const telegramPayloads: ChannelDispatchPayload[] = [];
      const telegramProvider: INotificationChannelProvider = {
        channel: "TELEGRAM",
        isConfigured: () => true,
        dispatch: async (payload) => {
          telegramPayloads.push(payload);
          return {
            channel: "TELEGRAM",
            status: "SENT",
            externalMessageId: `tg-${telegramPayloads.length}`,
          };
        },
      };

      const persisted: any[] = [];
      const statusUpdates: any[] = [];
      const customRegistry = createDefaultChannelProviderRegistry({
        sse: { sendToUser: () => {} } as unknown as SseManagerService,
        mail: {
          sendPpeViolationAlertEmail: async () => {},
          sendRaw: async () => {},
        } as unknown as MailService,
        zaloBot: {
          isConfigured: () => true,
          dispatchPpeViolationAlert: async () => ({ method: "mock" }),
          dispatchGenericMessage: async () => ({ method: "mock" }),
        },
      });
      customRegistry.register(telegramProvider);

      const service = new NotificationService(
        {
          findPreferencesByUserIds: async () => [],
          createManyNotifications: async (rows: any[]) => {
            persisted.push(...rows);
            return { count: rows.length };
          },
          updateIncidentNotificationStatus: async (
            incidentId: string,
            userId: string,
            channel: string,
            status: string,
          ) => {
            statusUpdates.push({ incidentId, userId, channel, status });
          },
        } as unknown as NotificationRepository,
        undefined,
        undefined,
        new EmailTemplateService(),
        { getIncidentById: async () => ({ id: INCIDENT_1, siteId: SITE_1 }) },
        { getIncidentRecipients: async () => [] },
        { isFeatureEnabled: async () => true },
        undefined,
        async () => null,
        { providerRegistry: customRegistry },
      );

      // 1. Direct send() to custom channel
      const sendRes = await service.send({
        userIds: [USER_1, USER_2],
        channels: ["TELEGRAM"],
        title: "Custom Plugin Direct",
        content: "Dispatched via custom provider",
        severity: NOTIFICATION_SEVERITY.HIGH,
      });
      assert.equal(sendRes.sentCount, 2);
      assert.equal(telegramPayloads.length, 2);

      // 2. Incident dispatch to custom channel
      const incRes = await service.dispatchIncidentNotification({
        incidentId: INCIDENT_1,
        siteId: SITE_1,
        cameraCode: "CAM-TG-01",
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.CRITICAL,
        recipientUserIds: [USER_1],
        channels: ["TELEGRAM"],
      });
      assert.ok(incRes.channels.includes("TELEGRAM"));
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(telegramPayloads.length, 3);
      assert.equal(
        telegramPayloads[2].incidentAlert?.displayName,
        "Thiếu mũ bảo hộ",
      );
      assert.equal(
        statusUpdates.find((u) => u.channel === "TELEGRAM")?.status,
        NOTIFICATION_STATUS.SENT,
      );
    });

    it("dynamically validates HTTP schemas against channelProviderRegistry while failing closed for unregistered channels", () => {
      assert.equal(
        sendNotificationSchema.safeParse({
          userIds: [USER_1],
          channels: ["UNREGISTERED_PAGER"],
          title: "Test",
          content: "Body",
        }).success,
        false,
      );

      const iotSirenProvider: INotificationChannelProvider = {
        channel: "IOT_SIREN",
        dispatch: async () => ({ channel: "IOT_SIREN", status: "SENT" }),
      };

      channelProviderRegistry.register(iotSirenProvider);
      try {
        assert.equal(
          sendNotificationSchema.safeParse({
            userIds: [USER_1],
            channels: ["IOT_SIREN"],
            title: "Siren",
            content: "Trigger",
          }).success,
          true,
        );
        assert.equal(
          dispatchIncidentNotificationSchema.safeParse({
            incidentId: INCIDENT_1,
            violationType: "FIRE_SMOKE",
            severity: "CRITICAL",
            channels: ["IOT_SIREN"],
          }).success,
          true,
        );
        assert.equal(
          createAlertRoutingRuleSchema.safeParse({
            name: "Fire siren",
            channels: ["IOT_SIREN"],
          }).success,
          true,
        );
      } finally {
        channelProviderRegistry.unregister("IOT_SIREN");
      }
    });

    it("notificationService.registerChannelProvider() shares channelProviderRegistry with Zod schemas and unregister restores fail-closed rejection", () => {
      assert.equal(
        sendNotificationSchema.safeParse({
          userIds: [USER_1],
          channels: ["SMS_GATEWAY"],
          title: "Test",
          content: "Body",
        }).success,
        false,
      );

      notificationService.registerChannelProvider({
        channel: "SMS_GATEWAY",
        dispatch: async () => ({ channel: "SMS_GATEWAY", status: "SENT" }),
      });

      try {
        assert.equal(
          sendNotificationSchema.safeParse({
            userIds: [USER_1],
            channels: ["SMS_GATEWAY"],
            title: "Test",
            content: "Body",
          }).success,
          true,
        );
        assert.equal(
          dispatchIncidentNotificationSchema.safeParse({
            incidentId: INCIDENT_1,
            violationType: "NO_HELMET",
            severity: "HIGH",
            channels: ["SMS_GATEWAY"],
          }).success,
          true,
        );
        assert.equal(
          createAlertRoutingRuleSchema.safeParse({
            name: "SMS fallback",
            channels: ["SMS_GATEWAY"],
          }).success,
          true,
        );
      } finally {
        notificationService.getChannelProviderRegistry().unregister("SMS_GATEWAY");
      }

      assert.equal(
        sendNotificationSchema.safeParse({
          userIds: [USER_1],
          channels: ["SMS_GATEWAY"],
          title: "Test",
          content: "Body",
        }).success,
        false,
      );
    });
  });
});
