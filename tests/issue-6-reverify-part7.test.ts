import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  authMiddleware,
  extractTokenFromRequest,
} from "../src/middlewares/auth.middleware";
import {
  NotificationService,
  fetchActiveRecipientIdsFromIdentity,
} from "../src/modules/notification/notification.service";
import { NotificationRepository } from "../src/modules/notification/notification.repository";
import { MailService } from "../src/common/services/mail.service";
import { SseManagerService } from "../src/common/services/sse-manager.service";
import { EmailTemplateService } from "../src/common/services/email-template.service";
import {
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  NOTIFICATION_STATUS,
} from "../src/common/constants/notification.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";

const INCIDENT_ID = "018f3a2b-c4d5-7e8f-9a0b-1c2d3e4f5a6b";
const SITE_ID = "018f3a2b-c4d5-7e8f-9a0b-1c2d3e4f5a6c";
const USER_A = "018f3a2b-c4d5-7e8f-9a0b-1c2d3e4f5a61";
const USER_B = "018f3a2b-c4d5-7e8f-9a0b-1c2d3e4f5a62";

function mockReq(opts: {
  path?: string;
  headers?: Record<string, string>;
  cookies?: Record<string, string>;
  query?: Record<string, string>;
}) {
  const path = opts.path || "/api/v1/notifications";
  return {
    path,
    originalUrl: path,
    baseUrl: "",
    headers: opts.headers || {},
    cookies: opts.cookies || {},
    query: opts.query || {},
  } as any;
}

const allowAllConfig = { isFeatureEnabled: async () => true } as any;

describe("Issue #6: Re-verify Part 7 (token order, dto.channels, template HTML, delivery status)", () => {
  describe("Item 1: SEC-28 token extraction order", () => {
    it("REST: Bearer wins over stale cookie; query ticket/token is never read", () => {
      assert.equal(
        extractTokenFromRequest(
          mockReq({
            headers: { authorization: "Bearer fresh-bearer" },
            cookies: { accessToken: "stale-cookie" },
          }),
        ),
        "fresh-bearer",
      );
      assert.equal(
        extractTokenFromRequest(mockReq({ cookies: { accessToken: "cookie-only" } })),
        "cookie-only",
      );
      assert.equal(extractTokenFromRequest(mockReq({ query: { ticket: "t" } })), undefined);
    });

    it("Stream: Bearer -> ?ticket= -> cookie", () => {
      const path = "/api/v1/notifications/stream";
      assert.equal(
        extractTokenFromRequest(
          mockReq({
            path,
            headers: { authorization: "Bearer stream-bearer" },
            query: { ticket: "sse-ticket" },
            cookies: { accessToken: "stale-cookie" },
          }),
        ),
        "stream-bearer",
      );
      assert.equal(
        extractTokenFromRequest(
          mockReq({ path, query: { ticket: "sse-ticket" }, cookies: { accessToken: "stale-cookie" } }),
        ),
        "sse-ticket",
      );
      assert.equal(
        extractTokenFromRequest(mockReq({ path, cookies: { accessToken: "cookie-only" } })),
        "cookie-only",
      );
    });

    it("REST: ?ticket= is rejected with 400 VALIDATION_ERROR like ?token=", async () => {
      for (const query of [{ ticket: "leaky" }, { token: "leaky" }]) {
        let err: any;
        await authMiddleware(mockReq({ query }), {} as any, (e?: any) => {
          err = e;
        });
        assert.equal(err?.statusCode, 400, JSON.stringify(query));
        assert.equal(err?.code, ERROR_CODE.VALIDATION_ERROR);
      }
    });
  });

  describe("Item 2 & 4: dispatchIncidentNotification honors dto.channels and records real delivery status", () => {
    function buildService(opts: { emailFails?: boolean }) {
      const persisted: any[] = [];
      const statusUpdates: any[] = [];
      const emailCalls: string[] = [];
      const zaloCalls: string[] = [];
      const sseCalls: string[] = [];
      const repo = {
        findPreferencesByUserIds: async () => [
          { userId: USER_A, channel: NOTIFICATION_CHANNEL.ZALO_BOT, enabled: true, severityThreshold: "LOW" },
          { userId: USER_B, channel: NOTIFICATION_CHANNEL.ZALO_BOT, enabled: true, severityThreshold: "LOW" },
        ],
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
      } as unknown as NotificationRepository;
      const mail = {
        sendPpeViolationAlertEmail: async (to: string) => {
          emailCalls.push(to);
          if (opts.emailFails && to.startsWith(USER_B)) throw new Error("SMTP 550");
        },
      } as unknown as MailService;
      const sse = {
        sendToUser: (userId: string) => {
          sseCalls.push(userId);
        },
      } as unknown as SseManagerService;
      const zaloBot: any = {
        findBindingsByUserIds: async (ids: string[]) => ids.map((userId) => ({ userId, chatId: `chat-${userId}` })),
        dispatchPpeViolationAlert: async (chatId: string) => {
          zaloCalls.push(chatId);
        },
        isConfigured: () => true,
      };
      const service = new NotificationService(
        repo,
        mail,
        sse,
        new EmailTemplateService(),
        { getIncidentById: async () => ({ id: INCIDENT_ID, siteId: SITE_ID }) },
        { getIncidentRecipients: async () => [] },
        allowAllConfig,
        zaloBot,
        async () => null,
      );
      return { service, persisted, statusUpdates, emailCalls, zaloCalls, sseCalls };
    }

    it("channels: ['IN_APP'] sends no email/Zalo and persists only IN_APP rows", async () => {
      const ctx = buildService({});
      const res = await ctx.service.dispatchIncidentNotification({
        incidentId: INCIDENT_ID,
        siteId: SITE_ID,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        recipientUserIds: [USER_A, USER_B],
        channels: [NOTIFICATION_CHANNEL.IN_APP],
      } as any);

      assert.equal(ctx.emailCalls.length, 0);
      assert.equal(ctx.zaloCalls.length, 0);
      assert.equal(ctx.sseCalls.length, 2);
      assert.deepEqual(res.channels, [NOTIFICATION_CHANNEL.IN_APP]);
      assert.ok(ctx.persisted.every((r) => r.channel === NOTIFICATION_CHANNEL.IN_APP));
    });

    it("channels: ['IN_APP','EMAIL'] skips Zalo; omitted channels keep preference-based fan-out", async () => {
      const explicit = buildService({});
      await explicit.service.dispatchIncidentNotification({
        incidentId: INCIDENT_ID,
        siteId: SITE_ID,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        recipientUserIds: [USER_A],
        channels: [NOTIFICATION_CHANNEL.IN_APP, NOTIFICATION_CHANNEL.EMAIL],
      } as any);
      assert.equal(explicit.emailCalls.length, 1);
      assert.equal(explicit.zaloCalls.length, 0);

      const implicit = buildService({});
      await implicit.service.dispatchIncidentNotification({
        incidentId: INCIDENT_ID,
        siteId: SITE_ID,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        recipientUserIds: [USER_A],
      } as any);
      assert.equal(implicit.emailCalls.length, 1);
      assert.equal(implicit.zaloCalls.length, 1);
    });

    it("EMAIL/ZALO rows start PENDING and are updated to SENT or FAILED after delivery settles", async () => {
      const ctx = buildService({ emailFails: true });
      await ctx.service.dispatchIncidentNotification({
        incidentId: INCIDENT_ID,
        siteId: SITE_ID,
        violationType: "NO_HELMET",
        severity: NOTIFICATION_SEVERITY.HIGH,
        recipientUserIds: [USER_A, USER_B],
      } as any);

      const emailRows = ctx.persisted.filter((r) => r.channel === NOTIFICATION_CHANNEL.EMAIL);
      assert.equal(emailRows.length, 2);
      assert.ok(emailRows.every((r) => r.status === NOTIFICATION_STATUS.PENDING && r.sentAt === null));

      await new Promise((resolve) => setImmediate(resolve));
      await new Promise((resolve) => setTimeout(resolve, 10));

      const find = (userId: string, channel: string) =>
        ctx.statusUpdates.find((u) => u.userId === userId && u.channel === channel)?.status;
      assert.equal(find(USER_A, NOTIFICATION_CHANNEL.EMAIL), NOTIFICATION_STATUS.SENT);
      assert.equal(find(USER_B, NOTIFICATION_CHANNEL.EMAIL), NOTIFICATION_STATUS.FAILED);
      assert.equal(find(USER_A, NOTIFICATION_CHANNEL.ZALO_BOT), NOTIFICATION_STATUS.SENT);
    });
  });

  describe("Item 3: testSendTemplate keeps rendered EMAIL HTML (matches previewTemplate)", () => {
    it("sends the same HTML body as previewTemplate instead of escaped text", async () => {
      const sentHtml: string[] = [];
      const template = {
        id: "tpl-1",
        code: "INCIDENT_FOLLOWUP",
        name: "Follow-up",
        channel: NOTIFICATION_CHANNEL.EMAIL,
        subjectTemplate: "Báo cáo {{incidentCode}}",
        contentTemplate: "<p>Sự cố <strong>{{incidentCode}}</strong> đã xử lý</p>",
        isActive: true,
      };
      const repo = {
        findTemplateByCode: async () => template,
        createManyNotifications: async (rows: any[]) => ({ count: rows.length }),
      } as unknown as NotificationRepository;
      const mail = {
        sendRaw: async (_to: string, _subject: string, html: string) => {
          sentHtml.push(html);
        },
      } as unknown as MailService;
      const service = new NotificationService(
        repo,
        mail,
        { sendToUser: () => {} } as unknown as SseManagerService,
        new EmailTemplateService(),
        undefined,
        undefined,
        allowAllConfig,
      );

      const variables = { incidentCode: "INC-<42>" };
      const preview = await service.previewTemplate(template.code, { variables } as any);
      await service.testSendTemplate(template.code, USER_A, { variables, toEmail: "qa@smartppe.vn" } as any);

      assert.equal(sentHtml.length, 1);
      assert.equal(sentHtml[0], preview.html);
      assert.ok(sentHtml[0].includes("<strong>INC-&lt;42&gt;</strong>"));
      assert.equal(sentHtml[0].includes("&lt;p&gt;"), false);
    });
  });

  describe("Item 4b: broadcast() M2M active-recipient-ids coverage", () => {
    it("fetchActiveRecipientIdsFromIdentity paginates cursor pages with M2M headers and fails closed to null on HTTP errors", async () => {
      const requestedUrls: string[] = [];
      const seenHeaders: Headers[] = [];
      const USER_C = "018f3a2b-c4d5-7e8f-9a0b-1c2d3e4f5a63";

      const ids = await fetchActiveRecipientIdsFromIdentity({
        baseUrl: "http://identity.internal:9999/",
        internalToken: "m2m-secret",
        gatewaySecret: "gw-secret",
        pageLimit: 2,
        fetchImpl: (async (url: string | URL, init?: RequestInit) => {
          requestedUrls.push(String(url));
          seenHeaders.push(new Headers(init?.headers));
          if (!String(url).includes("cursor=")) {
            return new Response(
              JSON.stringify({ success: true, data: { ids: [USER_A, USER_B], nextCursor: USER_B } }),
              { status: 200 },
            );
          }
          return new Response(
            JSON.stringify({ success: true, data: { ids: [USER_B, USER_C], nextCursor: null } }),
            { status: 200 },
          );
        }) as typeof fetch,
      });

      assert.deepEqual(ids, [USER_A, USER_B, USER_C]);
      assert.equal(requestedUrls.length, 2);
      assert.ok(requestedUrls[1].includes(`cursor=${USER_B}`));
      assert.equal(seenHeaders[0].get("x-internal-service-token"), "m2m-secret");
      assert.equal(seenHeaders[0].get("x-gateway-secret"), "gw-secret");

      const failed = await fetchActiveRecipientIdsFromIdentity({
        baseUrl: "http://identity.internal:9999",
        internalToken: "m2m-secret",
        fetchImpl: (async (url: string | URL) => {
          if (!String(url).includes("cursor=")) {
            return new Response(
              JSON.stringify({ success: true, data: { ids: [USER_A], nextCursor: USER_A } }),
              { status: 200 },
            );
          }
          return new Response("upstream error", { status: 503 });
        }) as typeof fetch,
      });
      assert.equal(failed, null);
    });

    it("broadcast() covers brand-new active users from identityClient while excluding deactivated stale DB users, and falls back when M2M returns null", async () => {
      const BRAND_NEW_USER = "018f3a2b-c4d5-7e8f-9a0b-1c2d3e4f5a99";
      const DEACTIVATED_USER = "018f3a2b-c4d5-7e8f-9a0b-1c2d3e4f5a88";

      const m2mPersisted: any[] = [];
      const m2mService = new NotificationService(
        {
          findDistinctUserIds: async () => [DEACTIVATED_USER],
          createManyNotifications: async (rows: any[]) => {
            m2mPersisted.push(...rows);
            return { count: rows.length };
          },
        } as unknown as NotificationRepository,
        {} as MailService,
        { broadcast: () => {} } as unknown as SseManagerService,
        new EmailTemplateService(),
        undefined,
        {
          getIncidentRecipients: async () => [],
          getActiveRecipientIds: async () => [USER_A, BRAND_NEW_USER],
        },
        allowAllConfig,
      );

      const m2mRes = await m2mService.broadcast({
        title: "Bảo trì hệ thống",
        content: "Thông báo chung",
      } as any);
      assert.equal(m2mRes.totalRecipients, 2);
      assert.deepEqual(
        m2mPersisted.map((r) => r.userId),
        [USER_A, BRAND_NEW_USER],
      );

      const fallbackPersisted: any[] = [];
      const fallbackService = new NotificationService(
        {
          findDistinctUserIds: async () => [USER_B],
          createManyNotifications: async (rows: any[]) => {
            fallbackPersisted.push(...rows);
            return { count: rows.length };
          },
        } as unknown as NotificationRepository,
        {} as MailService,
        { broadcast: () => {} } as unknown as SseManagerService,
        new EmailTemplateService(),
        undefined,
        {
          getIncidentRecipients: async () => [{ id: BRAND_NEW_USER }],
          getActiveRecipientIds: async () => null,
        },
        allowAllConfig,
      );

      const fallbackRes = await fallbackService.broadcast({
        title: "Fallback test",
        content: "Nội dung",
      } as any);
      assert.equal(fallbackRes.totalRecipients, 2);
      assert.deepEqual(
        fallbackPersisted.map((r) => r.userId),
        [USER_B, BRAND_NEW_USER],
      );
    });
  });
});
