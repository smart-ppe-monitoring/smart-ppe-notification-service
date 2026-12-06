import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { uuidv7 } from "uuidv7";
import {
  EVENT_NAMES,
  EVENT_BUS_CONSTANTS,
} from "../src/common/constants/event.constant";
import {
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  NOTIFICATION_STATUS,
  EMAIL_TEMPLATE_KEY,
} from "../src/common/constants/notification.constant";
import { EventBusService } from "../src/common/services/event-bus.service";
import { NotificationSubscriber } from "../src/common/subscribers/notification.subscriber";
import { EmailTemplateService } from "../src/common/services/email-template.service";
import { envConfig } from "../src/config/env.config";

describe("C.1: notification.dispatch_requested Consumer & Activity Summary Digest Dispatch", () => {
  let bus: EventBusService;

  beforeEach(() => {
    bus = new EventBusService();
  });

  afterEach(async () => {
    await bus.close();
  });

  it("defines NOTIFICATION_DISPATCH_REQUESTED in EVENT_NAMES and routes it to NOTIFICATION_QUEUE_NAME in standalone mode", async () => {
    assert.strictEqual(
      EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      "notification.dispatch_requested",
    );

    const addedJobs: Array<{ queue: string; name: string; id: string }> = [];
    const origStandalone = envConfig.notification.standalone;
    (envConfig.notification as any).standalone = true;
    (bus as any).isRedisAvailable = true;
    (bus as any).notificationQueue = {
      add: async (name: string, env: any, opts: any) => {
        addedJobs.push({
          queue: EVENT_BUS_CONSTANTS.NOTIFICATION_QUEUE_NAME,
          name,
          id: opts?.jobId || env.id,
        });
      },
      close: async () => {},
    };
    (bus as any).queue = {
      add: async (name: string, env: any, opts: any) => {
        addedJobs.push({
          queue: EVENT_BUS_CONSTANTS.DEFAULT_QUEUE_NAME,
          name,
          id: opts?.jobId || env.id,
        });
      },
      close: async () => {},
    };

    try {
      await bus.publish(
        EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
        {
          userId: uuidv7(),
          channel: NOTIFICATION_CHANNEL.EMAIL,
          toEmail: "admin@smartppe.vn",
          templateKey: EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST,
        },
        { useOutbox: false },
      );

      assert.strictEqual(addedJobs.length, 1);
      assert.strictEqual(
        addedJobs[0].queue,
        EVENT_BUS_CONSTANTS.NOTIFICATION_QUEUE_NAME,
      );
      assert.strictEqual(
        addedJobs[0].name,
        EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      );
    } finally {
      (envConfig.notification as any).standalone = origStandalone;
      (bus as any).isRedisAvailable = false;
      (bus as any).notificationQueue = undefined;
      (bus as any).queue = undefined;
    }
  });

  it("renders ACTIVITY_SUMMARY_DIGEST template and dispatches EMAIL via MailService.sendRaw", async () => {
    const sentEmails: Array<{ to: string; subject: string; html: string }> = [];
    const mockMailService: any = {
      sendRaw: async (to: string, subject: string, html: string) => {
        sentEmails.push({ to, subject, html });
      },
    };
    const templateService = new EmailTemplateService();
    (templateService as any).renderAsync = async (
      key: string,
      data: Record<string, unknown>,
    ) => templateService.render(key as any, data);

    const subscriber = new NotificationSubscriber(
      mockMailService,
      bus,
      { isFeatureEnabled: async () => true },
      { findUserPreferenceForChannel: async () => null },
      templateService,
      { sendToUser: () => {} },
    );
    subscriber.register();

    const adminId = uuidv7();
    await bus.dispatchDirectly({
      id: uuidv7(),
      name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      payload: {
        userId: adminId,
        channel: NOTIFICATION_CHANNEL.EMAIL,
        severity: NOTIFICATION_SEVERITY.NORMAL,
        title: "Báo cáo tổng kết hoạt động hệ thống",
        toEmail: "admin@smartppe.vn",
        templateKey: EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST,
        templateData: {
          period: "Hàng tuần",
          startDate: "2026-11-30",
          endDate: "2026-12-06",
          newUsersCount: 12,
          activeSessionsCount: 45,
          notificationsSentCount: 128,
          emailsSentCount: 34,
          webhookDeliveriesCount: 9,
          auditLogsCount: 256,
        },
        subject: "Báo cáo tổng kết hoạt động hệ thống",
      },
      timestamp: Date.now(),
      source: "identity-service",
    });

    assert.strictEqual(sentEmails.length, 1);
    assert.strictEqual(sentEmails[0].to, "admin@smartppe.vn");
    assert.match(
      sentEmails[0].subject,
      /\[Báo cáo Hàng tuần\] Tổng kết hoạt động hệ thống \(2026-11-30 - 2026-12-06\)/,
    );
    assert.ok(sentEmails[0].html.includes("2026-11-30"));
    assert.ok(sentEmails[0].html.includes("2026-12-06"));
    assert.ok(sentEmails[0].html.includes("128"));
    assert.ok(sentEmails[0].html.includes("256"));
  });

  it("respects feature flag, user EMAIL preference, and invalid/missing toEmail", async () => {
    let sendCalls = 0;
    const mockMailService: any = {
      sendRaw: async () => {
        sendCalls += 1;
      },
    };
    const templateService = new EmailTemplateService();
    (templateService as any).renderAsync = async (
      key: string,
      data: Record<string, unknown>,
    ) => templateService.render(key as any, data);

    // 1. Global notifications disabled
    const busDisabled = new EventBusService();
    new NotificationSubscriber(
      mockMailService,
      busDisabled,
      { isFeatureEnabled: async () => false },
      { findUserPreferenceForChannel: async () => null },
      templateService,
      { sendToUser: () => {} },
    ).register();

    await busDisabled.dispatchDirectly({
      id: uuidv7(),
      name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      payload: {
        userId: uuidv7(),
        channel: NOTIFICATION_CHANNEL.EMAIL,
        toEmail: "admin@smartppe.vn",
        templateKey: EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST,
        templateData: { period: "Hàng ngày" },
      },
      timestamp: Date.now(),
      source: "identity-service",
    });
    await busDisabled.close();

    // 2. User EMAIL preference explicitly disabled
    const busPrefOff = new EventBusService();
    new NotificationSubscriber(
      mockMailService,
      busPrefOff,
      { isFeatureEnabled: async () => true },
      { findUserPreferenceForChannel: async () => ({ enabled: false } as any) },
      templateService,
      { sendToUser: () => {} },
    ).register();

    await busPrefOff.dispatchDirectly({
      id: uuidv7(),
      name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      payload: {
        userId: uuidv7(),
        channel: NOTIFICATION_CHANNEL.EMAIL,
        toEmail: "admin@smartppe.vn",
        templateKey: EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST,
        templateData: { period: "Hàng ngày" },
      },
      timestamp: Date.now(),
      source: "identity-service",
    });
    await busPrefOff.close();

    // 3. Missing / invalid toEmail is skipped cleanly without throwing
    new NotificationSubscriber(
      mockMailService,
      bus,
      { isFeatureEnabled: async () => true },
      { findUserPreferenceForChannel: async () => null },
      templateService,
      { sendToUser: () => {} },
    ).register();

    await bus.dispatchDirectly({
      id: uuidv7(),
      name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      payload: {
        userId: uuidv7(),
        channel: NOTIFICATION_CHANNEL.EMAIL,
        toEmail: "invalid-email-address",
        templateKey: EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST,
      },
      timestamp: Date.now(),
      source: "identity-service",
    });

    await bus.dispatchDirectly({
      id: uuidv7(),
      name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      payload: {
        userId: uuidv7(),
        channel: NOTIFICATION_CHANNEL.EMAIL,
        toEmail: "admin@smartppe.vn\r\nBcc: evil@attacker.com",
        templateKey: EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST,
      },
      timestamp: Date.now(),
      source: "identity-service",
    });

    assert.strictEqual(sendCalls, 0);
  });

  it("rethrows MailService error to trigger BullMQ retry/DLQ and falls back to baseLayout for CUSTOM emails without html", async () => {
    const sentEmails: Array<{ to: string; subject: string; html: string }> = [];
    let shouldFail = true;
    const mockMailService: any = {
      sendRaw: async (to: string, subject: string, html: string) => {
        if (shouldFail) {
          throw new Error("Resend 503 unavailable");
        }
        sentEmails.push({ to, subject, html });
      },
    };
    const templateService = new EmailTemplateService();
    (templateService as any).renderAsync = async (
      key: string,
      data: Record<string, unknown>,
    ) => templateService.render(key as any, data);

    new NotificationSubscriber(
      mockMailService,
      bus,
      { isFeatureEnabled: async () => true },
      { findUserPreferenceForChannel: async () => null },
      templateService,
      { sendToUser: () => {} },
    ).register();

    await assert.rejects(
      () =>
        bus.dispatchDirectly({
          id: uuidv7(),
          name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
          payload: {
            userId: uuidv7(),
            channel: NOTIFICATION_CHANNEL.EMAIL,
            toEmail: "admin@smartppe.vn",
            templateKey: EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST,
            templateData: { period: "Hàng ngày" },
          },
          timestamp: Date.now(),
          source: "identity-service",
        }),
      /Resend 503 unavailable/,
    );

    shouldFail = false;
    await bus.dispatchDirectly({
      id: uuidv7(),
      name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      payload: {
        userId: uuidv7(),
        channel: NOTIFICATION_CHANNEL.EMAIL,
        toEmail: "ops@smartppe.vn",
        templateKey: EMAIL_TEMPLATE_KEY.CUSTOM,
        subject: "Thông báo bảo trì\r\nInjected: bad",
        content: "Hệ thống bảo trì <script>alert(1)</script>\nChi tiết",
      },
      timestamp: Date.now(),
      source: "identity-service",
    });

    assert.strictEqual(sentEmails.length, 1);
    assert.strictEqual(sentEmails[0].to, "ops@smartppe.vn");
    assert.ok(!sentEmails[0].subject.includes("\r"));
    assert.ok(!sentEmails[0].subject.includes("\n"));
    assert.ok(!sentEmails[0].html.includes("<script>"));
    assert.ok(sentEmails[0].html.includes("&lt;script&gt;"));
    assert.ok(sentEmails[0].html.includes("<br/>"));
  });

  it("persists IN_APP notifications and pushes SSE on notification.dispatch_requested", async () => {
    const createdRows: any[] = [];
    const sseEvents: Array<{ userId: string; event: any }> = [];
    const userId = uuidv7();

    new NotificationSubscriber(
      { sendRaw: async () => {} } as any,
      bus,
      { isFeatureEnabled: async () => true },
      {
        findUserPreferenceForChannel: async () => null,
        createSingleNotification: async (data: any) => {
          createdRows.push(data);
          return {
            id: "notif-1",
            createdAt: new Date("2026-12-06T08:00:00.000Z"),
          } as any;
        },
      },
      new EmailTemplateService(),
      {
        sendToUser: (uid: string, ev: any) => {
          sseEvents.push({ userId: uid, event: ev });
        },
      },
    ).register();

    const longTitle = "A".repeat(270);
    await bus.dispatchDirectly({
      id: uuidv7(),
      name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      payload: {
        userId,
        channel: NOTIFICATION_CHANNEL.IN_APP,
        type: "ALERT",
        severity: NOTIFICATION_SEVERITY.HIGH,
        title: longTitle,
        content: "Đăng nhập từ thiết bị lạ",
      },
      timestamp: Date.now(),
      source: "identity-service",
    });

    assert.strictEqual(createdRows.length, 1);
    assert.strictEqual(createdRows[0].userId, userId);
    assert.strictEqual(createdRows[0].channel, NOTIFICATION_CHANNEL.IN_APP);
    assert.strictEqual(createdRows[0].status, NOTIFICATION_STATUS.SENT);
    assert.strictEqual(createdRows[0].title.length, 255);
    assert.ok(createdRows[0].title.endsWith("..."));

    assert.strictEqual(sseEvents.length, 1);
    assert.strictEqual(sseEvents[0].userId, userId);
    assert.strictEqual(sseEvents[0].event.type, "notification:new");
    assert.strictEqual(sseEvents[0].event.data.id, "notif-1");

    // Whitespace-only title falls back to default title instead of ""
    await bus.dispatchDirectly({
      id: uuidv7(),
      name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
      payload: {
        userId,
        channel: NOTIFICATION_CHANNEL.IN_APP,
        title: "   ",
        content: "Test default title fallback",
      },
      timestamp: Date.now(),
      source: "identity-service",
    });
    assert.strictEqual(createdRows.length, 2);
    assert.strictEqual(createdRows[1].title, "Thông báo hệ thống");
  });
});
