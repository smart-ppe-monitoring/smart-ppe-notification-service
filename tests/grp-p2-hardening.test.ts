import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { NotificationRepository } from "../src/modules/notification/notification.repository";
import { NotificationService } from "../src/modules/notification/notification.service";
import { zaloWebhookUpdateSchema } from "../src/modules/zalo-bot/zalo-bot.validation";
import {
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  NOTIFICATION_STATUS,
  NOTIFICATION_TYPE,
} from "../src/common/constants/notification.constant";

describe("GRP-P2-02 Notification Service Hardening", () => {
  const userA = "018f0000-0000-7000-8000-000000000001";
  const userB = "018f0000-0000-7000-8000-000000000002";

  it("findMany composes isRead and explicit status via AND without overwriting, and maps HIGH severity to ALERT", async () => {
    let capturedWhere: any = null;
    const mockDb = {
      notification: {
        findMany: async (args: any) => {
          if (args.select?.channel) return [];
          capturedWhere = args.where;
          return [
            {
              id: "n-1",
              userId: userA,
              incidentId: null,
              templateId: null,
              channel: NOTIFICATION_CHANNEL.IN_APP,
              title: "High Alert",
              content: "Vest missing",
              severity: NOTIFICATION_SEVERITY.HIGH,
              status: NOTIFICATION_STATUS.SENT,
              sentAt: new Date(),
              readAt: null,
              archivedAt: null,
              createdAt: new Date(),
            },
          ];
        },
        count: async () => 1,
      },
    } as any;

    const repo = new NotificationRepository(mockDb);
    const [items] = await repo.findMany(userA, {
      isRead: false,
      status: NOTIFICATION_STATUS.FAILED,
      page: 1,
      limit: 10,
    });

    assert.equal(capturedWhere.status, undefined);
    assert.ok(Array.isArray(capturedWhere.AND));
    assert.deepStrictEqual(
      capturedWhere.AND.find((c: any) => typeof c.status === "object"),
      { status: { not: NOTIFICATION_STATUS.READ } },
    );
    assert.deepStrictEqual(
      capturedWhere.AND.find((c: any) => c.status === NOTIFICATION_STATUS.FAILED),
      { status: NOTIFICATION_STATUS.FAILED },
    );
    assert.equal(items[0].type, NOTIFICATION_TYPE.ALERT);
  });

  it("findDistinctUserIds paginates beyond 1,000 rows without truncation", async () => {
    const batch1 = Array.from({ length: 1000 }, (_, i) => ({
      userId: `018f0000-0000-7000-8000-${String(i + 1).padStart(12, "0")}`,
    }));
    const batch2 = [
      { userId: "018f0000-0000-7000-8000-000000001001" },
      { userId: "018f0000-0000-7000-8000-000000001002" },
    ];
    let notifCalls = 0;

    const mockDb = {
      notificationPreference: {
        findMany: async () => [],
      },
      notification: {
        findMany: async () => {
          notifCalls += 1;
          return notifCalls === 1 ? batch1 : batch2;
        },
      },
    } as any;

    const repo = new NotificationRepository(mockDb);
    const ids = await repo.findDistinctUserIds();
    assert.equal(ids.length, 1002);
    assert.equal(notifCalls, 2);
  });

  it("send() records FAILED for failing recipients and SENT for succeeding recipients before DB write", async () => {
    let persisted: any[] = [];
    const service = new NotificationService(
      {
        createManyNotifications: async (rows: any[]) => {
          persisted = rows;
          return { count: rows.length };
        },
      } as any,
      {
        sendRaw: async (email: string) => {
          if (email === "bad@example.com") {
            throw new Error("SMTP 550 mailbox unavailable");
          }
          return true;
        },
      } as any,
      { sendToUser: () => {} } as any,
      undefined,
      undefined,
      { baseLayout: (_s: string, h: string) => h } as any,
      { isFeatureEnabled: async () => true },
    );

    const res = await service.send({
      userIds: [userA, userB],
      channels: [NOTIFICATION_CHANNEL.EMAIL],
      title: "Test",
      content: "Body",
      recipientEmails: {
        [userA]: "good@example.com",
        [userB]: "bad@example.com",
      },
    } as any);

    assert.equal(res.sentCount, 1);
    const rowA = persisted.find((r) => r.userId === userA);
    const rowB = persisted.find((r) => r.userId === userB);
    assert.equal(rowA.status, NOTIFICATION_STATUS.SENT);
    assert.ok(rowA.sentAt instanceof Date);
    assert.equal(rowB.status, NOTIFICATION_STATUS.FAILED);
    assert.equal(rowB.sentAt, null);
  });

  it("broadcast() chunks DB inserts at 500 records per batch", async () => {
    const manyUsers = Array.from(
      { length: 650 },
      (_, i) => `018f0000-0000-7000-8000-${String(i + 1).padStart(12, "0")}`,
    );
    const batchSizes: number[] = [];
    const service = new NotificationService(
      {
        findDistinctUserIds: async () => manyUsers,
        createManyNotifications: async (rows: any[]) => {
          batchSizes.push(rows.length);
          return { count: rows.length };
        },
      } as any,
      {} as any,
      { broadcast: () => {} } as any,
    );

    const res = await service.broadcast({
      title: "Maintenance",
      content: "Scheduled window",
      severity: NOTIFICATION_SEVERITY.HIGH,
    });

    assert.equal(res.totalRecipients, 650);
    assert.deepStrictEqual(batchSizes, [500, 150]);
  });

  it("zaloWebhookUpdateSchema rejects arbitrary unknown payloads matched previously by probe passthrough", () => {
    const rogue = zaloWebhookUpdateSchema.safeParse({
      ok: true,
      attackerPayload: "injected",
    });
    assert.equal(rogue.success, false);

    const validProbe = zaloWebhookUpdateSchema.safeParse({ ok: true });
    assert.equal(validProbe.success, true);
  });
});
