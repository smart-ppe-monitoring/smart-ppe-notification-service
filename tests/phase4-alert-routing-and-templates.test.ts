import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type http from "node:http";
import type { AddressInfo } from "node:net";
import jwt from "jsonwebtoken";
import notificationApp from "../src/notification.app";
import { NotificationSubscriber } from "../src/common/subscribers/notification.subscriber";
import { jwtConfig } from "../src/config/jwt.config";
import { envConfig } from "../src/config/env.config";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { EVENT_NAMES } from "../src/common/constants/event.constant";
import {
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  SYSTEM_BROADCAST_USER_ID,
} from "../src/common/constants/notification.constant";
import {
  RULE_CATALOG_REDIS_CHANNELS,
  RULE_CATEGORY,
  SafetyRuleCatalogItem,
} from "../src/common/constants/rule-catalog.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";
import { decryptSecret } from "../src/common/helpers/crypto.helper";
import { EventBusService } from "../src/common/services/event-bus.service";
import { MailService } from "../src/common/services/mail.service";
import { SseManagerService } from "../src/common/services/sse-manager.service";
import { EmailTemplateService } from "../src/common/services/email-template.service";
import { RuleCatalogCacheService } from "../src/common/services/rule-catalog-cache.service";
import {
  AlertRoutingEngine,
  AlertRoutingRuleEntity,
  isRuleActiveAt,
  isValidIanaTimezone,
} from "../src/modules/notification/alert-routing.engine";
import { createDefaultChannelProviderRegistry } from "../src/modules/notification/providers";
import { NotificationService } from "../src/modules/notification/notification.service";
import { NotificationRepository } from "../src/modules/notification/notification.repository";
import { notificationRepository } from "../src/modules/notification/notification.repository";
import {
  createAlertRoutingRuleSchema,
  updateAlertRoutingRuleSchema,
} from "../src/modules/notification/notification.validation";

const INCIDENT_ID = "01950000-1111-7000-8000-000000000001";
const SITE_A = "01950000-1111-7000-8000-000000000010";
const SITE_B = "01950000-1111-7000-8000-000000000020";
const ZONE_1 = "01950000-1111-7000-8000-000000000030";
const ZONE_2 = "01950000-1111-7000-8000-000000000031";
const USER_1 = "01950000-1111-7000-8000-000000000041";
const USER_2 = "01950000-1111-7000-8000-000000000042";
const ADMIN_ID = "01950000-1111-7000-8000-000000000099";

describe("Phase 4 (M2): Alert Routing Rules & Dynamic Template Interpolation", () => {
  describe("1. RuleCatalogCacheService & Dynamic Template Interpolation", () => {
    it("caches remote SafetyRuleCatalog, invalidates via Redis Pub/Sub & EventBus, and falls back to seed catalog", async () => {
      let fetchCalls = 0;
      let catalogVersion = 1;
      const cache = new RuleCatalogCacheService(async () => {
        fetchCalls++;
        return [
          {
            code: "FIRE_SMOKE",
            category: RULE_CATEGORY.HAZARD,
            displayNameVi: `Phát hiện cháy khói v${catalogVersion}`,
            displayNameEn: "Fire & Smoke",
            icon: "Flame",
            colorHex: "#dc2626",
            defaultSeverity: "CRITICAL",
            alertTemplateVi:
              "Khẩn cấp [{severity}]: {displayName} tại {cameraName} - {zoneName} ({siteName})",
            aiStrategyType: "STANDALONE_EVENT",
            aiRuleMetadata: { targetClass: "fire" },
            defaultParams: {
              enabled: true,
              confirmationSeconds: 1,
              cooldownSeconds: 15,
              minConfidence: 0.5,
            },
            isArchived: false,
            sortOrder: 5,
          } satisfies SafetyRuleCatalogItem,
        ];
      });

      const first = await cache.getByCode("FIRE_SMOKE");
      assert.equal(first?.displayNameVi, "Phát hiện cháy khói v1");
      assert.equal(fetchCalls, 1);

      // Cached read
      await cache.getByCode("FIRE_SMOKE");
      assert.equal(fetchCalls, 1);

      // Invalidate via Redis Pub/Sub message
      catalogVersion = 2;
      cache.handlePubSubMessage(
        RULE_CATALOG_REDIS_CHANNELS.CATALOG_UPDATED,
        JSON.stringify({ code: "FIRE_SMOKE" }),
      );
      const second = await cache.getByCode("FIRE_SMOKE");
      assert.equal(second?.displayNameVi, "Phát hiện cháy khói v2");
      assert.equal(fetchCalls, 2);

      // Invalidate via EventBus
      catalogVersion = 3;
      const bus = new EventBusService();
      cache.registerEventBus(bus);
      await bus.dispatchDirectly({
        id: "evt-cat-1",
        name: EVENT_NAMES.PPE_CATALOG_UPDATED,
        payload: { action: "UPDATED", code: "FIRE_SMOKE" },
        timestamp: Date.now(),
        source: "site-service",
      });
      const third = await cache.getByCode("FIRE_SMOKE");
      assert.equal(third?.displayNameVi, "Phát hiện cháy khói v3");
      await bus.close();
      await cache.close();

      // Failing remote fetcher falls back cleanly to DEFAULT_SEED_RULE_CATALOG
      const fallbackCache = new RuleCatalogCacheService(async () => {
        throw new Error("Site Service unreachable");
      });
      const seedItem = await fallbackCache.getByCode("NO_HARDHAT"); // legacy alias -> NO_HELMET
      assert.equal(seedItem?.code, "NO_HELMET");
      assert.equal(seedItem?.displayNameVi, "Thiếu mũ bảo hộ");
      await fallbackCache.close();
    });

    it("interpolates dynamic template placeholders, preserves camera identifier invariant, and escapes HTML only in email", async () => {
      const cache = new RuleCatalogCacheService(async () => [
        {
          code: "FALL_DETECTED",
          category: RULE_CATEGORY.BEHAVIOR,
          displayNameVi: "Té ngã <nguy hiểm>",
          displayNameEn: "Fall Detected",
          icon: "AlertTriangle",
          colorHex: "#dc2626",
          defaultSeverity: "CRITICAL",
          // Template intentionally omits {cameraName} to test camera invariant
          alertTemplateVi: "Cảnh báo {displayName} tại {zoneName} ({category})",
          aiStrategyType: "POSE_BEHAVIOR",
          aiRuleMetadata: {},
          defaultParams: {
            enabled: true,
            confirmationSeconds: 2,
            cooldownSeconds: 30,
            minConfidence: 0.5,
          },
          isArchived: false,
          sortOrder: 1,
        },
      ]);

      const formatted = await cache.formatDynamicIncidentAlert({
        violationType: "FALL_DETECTED",
        severity: "CRITICAL",
        cameraCode: "CAM-SCAFFOLD-02",
        zoneName: "Khu giàn giáo A",
        siteName: "Công trường Metro",
      });

      assert.equal(formatted.ruleCategory, RULE_CATEGORY.BEHAVIOR);
      assert.ok(
        formatted.content.includes("Té ngã <nguy hiểm>"),
        "Plain-text channels must not HTML-escape text",
      );
      assert.ok(formatted.content.includes("Khu giàn giáo A"));
      assert.ok(
        formatted.content.includes("CAM-SCAFFOLD-02"),
        "Camera identifier must always be preserved in content",
      );
      assert.ok(formatted.title.length <= 255);

      // Verify MailService HTML-escapes dynamic fields
      const sentEmails: Array<{ subject: string; html: string }> = [];
      const mail = new MailService();
      mail.sendRaw = async (_to, subject, html) => {
        sentEmails.push({ subject, html });
      };
      await mail.sendPpeViolationAlertEmail("safety@ppe.local", {
        incidentId: INCIDENT_ID,
        violationType: "FALL_DETECTED",
        displayName: formatted.displayName,
        ruleCategory: formatted.ruleCategory,
        severity: "CRITICAL",
        cameraCode: "CAM-SCAFFOLD-02",
        zoneName: formatted.zoneName,
        siteName: formatted.siteName,
        renderedSummary: formatted.renderedTemplate,
      });

      assert.equal(sentEmails.length, 1);
      assert.ok(sentEmails[0].html.includes("Té ngã &lt;nguy hiểm&gt;"));
      assert.equal(sentEmails[0].html.includes("<nguy hiểm>"), false);
      assert.ok(sentEmails[0].html.includes("Khu giàn giáo A"));
      await cache.close();
    });
  });

  describe("2. AlertRoutingEngine: Shift Schedules, Timezones, Filters, Webhook Dedup & Backward Compatibility", () => {
    it("evaluates daytime & overnight shifts across IANA timezones accurately", () => {
      assert.equal(isValidIanaTimezone("Asia/Ho_Chi_Minh"), true);
      assert.equal(isValidIanaTimezone("Invalid/Timezone"), false);

      // Empty schedules = 24/7
      assert.equal(isRuleActiveAt([], new Date("2026-12-29T15:00:00Z")), true);

      // Daytime shift: 08:00 - 17:00 Asia/Ho_Chi_Minh (UTC+7), Tue (2)
      const dayShift = [
        {
          daysOfWeek: [2],
          startTime: "08:00",
          endTime: "17:00",
          timezone: "Asia/Ho_Chi_Minh",
        },
      ];
      // 2026-12-29 is Tuesday; 02:00 UTC = 09:00 UTC+7 -> active
      assert.equal(isRuleActiveAt(dayShift, new Date("2026-12-29T02:00:00Z")), true);
      // 2026-12-29 11:00 UTC = 18:00 UTC+7 -> outside shift
      assert.equal(isRuleActiveAt(dayShift, new Date("2026-12-29T11:00:00Z")), false);

      // Overnight shift: 22:00 - 06:00 starting Tuesday (2)
      const nightShift = [
        {
          daysOfWeek: [2],
          startTime: "22:00",
          endTime: "06:00",
          timezone: "Asia/Ho_Chi_Minh",
        },
      ];
      // Tuesday 23:00 UTC+7 (= 16:00Z on 2026-12-29) -> active
      assert.equal(isRuleActiveAt(nightShift, new Date("2026-12-29T16:00:00Z")), true);
      // Wednesday 04:00 UTC+7 (= 21:00Z on 2026-12-29) -> still active (prev day Tuesday!)
      assert.equal(isRuleActiveAt(nightShift, new Date("2026-12-29T21:00:00Z")), true);
      // Wednesday 07:00 UTC+7 (= 00:00Z on 2026-12-30) -> inactive
      assert.equal(isRuleActiveAt(nightShift, new Date("2026-12-30T00:00:00Z")), false);
    });

    it("routes by category, violationCode, site, zone, minSeverity, and falls back to NotificationPreference when unmatched", () => {
      const engine = new AlertRoutingEngine();
      const rules: AlertRoutingRuleEntity[] = [
        {
          id: "rule-hazard-zone1",
          name: "Fire in Zone 1",
          userId: null,
          siteId: SITE_A,
          zoneId: ZONE_1,
          ruleCategory: "HAZARD",
          violationCode: null,
          minSeverity: "HIGH",
          channels: ["IN_APP", "EMAIL", "ZALO_BOT"],
          schedules: [],
          webhookUrl: null,
          isActive: true,
          priority: 10,
        },
        {
          id: "rule-user2-no-helmet",
          name: "User 2 NO_HELMET override",
          userId: USER_2,
          siteId: null,
          zoneId: null,
          ruleCategory: null,
          violationCode: "NO_HELMET",
          minSeverity: "MEDIUM",
          channels: ["ZALO_BOT"],
          schedules: [],
          webhookUrl: null,
          isActive: true,
          priority: 5,
        },
      ];

      const userPrefMap = new Map([
        [
          USER_1,
          new Map([
            [NOTIFICATION_CHANNEL.IN_APP, { channel: "IN_APP", enabled: true, severityThreshold: "LOW" }],
            [NOTIFICATION_CHANNEL.EMAIL, { channel: "EMAIL", enabled: true, severityThreshold: "HIGH" }],
            [NOTIFICATION_CHANNEL.ZALO_BOT, { channel: "ZALO_BOT", enabled: false, severityThreshold: "HIGH" }],
          ]),
        ],
        [
          USER_2,
          new Map([
            [NOTIFICATION_CHANNEL.IN_APP, { channel: "IN_APP", enabled: true, severityThreshold: "LOW" }],
            [NOTIFICATION_CHANNEL.EMAIL, { channel: "EMAIL", enabled: false, severityThreshold: "HIGH" }],
          ]),
        ],
      ]);

      // Case A: HAZARD in Site A, Zone 1 -> matches rule-hazard-zone1 (includes ZALO_BOT for USER_1 even though preference had ZALO_BOT off)
      const hazardEval = engine.evaluate({
        context: {
          incidentId: INCIDENT_ID,
          siteId: SITE_A,
          zoneId: ZONE_1,
          ruleCategory: "HAZARD",
          violationCode: "FIRE_SMOKE",
          severity: "CRITICAL",
          detectedAt: new Date(),
        },
        rules,
        recipientIds: [USER_1],
        userPrefMap,
      });
      assert.deepEqual(
        hazardEval.recipientPlans.get(USER_1)?.channels.sort(),
        ["EMAIL", "IN_APP", "ZALO_BOT"],
      );
      assert.equal(hazardEval.recipientPlans.get(USER_1)?.usedFallbackPreferences, false);

      // Case B: PPE NO_HELMET in Zone 2 -> USER_1 falls back to NotificationPreference, USER_2 uses user-scoped rule
      const ppeEval = engine.evaluate({
        context: {
          incidentId: INCIDENT_ID,
          siteId: SITE_A,
          zoneId: ZONE_2,
          ruleCategory: "PPE",
          violationCode: "NO_HARDHAT", // legacy alias -> NO_HELMET
          severity: "HIGH",
          detectedAt: new Date(),
        },
        rules,
        recipientIds: [USER_1, USER_2],
        userPrefMap,
      });
      assert.equal(ppeEval.recipientPlans.get(USER_1)?.usedFallbackPreferences, true);
      assert.deepEqual(
        ppeEval.recipientPlans.get(USER_1)?.channels.sort(),
        ["EMAIL", "IN_APP"],
      );
      assert.equal(ppeEval.recipientPlans.get(USER_2)?.usedFallbackPreferences, false);
      assert.deepEqual(ppeEval.recipientPlans.get(USER_2)?.channels, ["ZALO_BOT"]);
    });

    it("deduplicates global WEBHOOK rules once per (incidentId, webhookUrl) and fires even when recipientUserIds is empty", async () => {
      const persistedRows: any[] = [];
      const webhookDeliveries: Array<{ url: string; signature?: string; body: any }> = [];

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
        webhookOptions: {
          allowPrivate: false,
          dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
          redirectChecker: async () => ({ status: 200, headers: {} }),
          httpPostImpl: async (params) => {
            webhookDeliveries.push({
              url: params.url.toString(),
              signature: params.headers["X-Webhook-Signature"],
              body: JSON.parse(params.body),
            });
            return { statusCode: 200, body: "ok" };
          },
          systemConfigCache: { isFeatureEnabled: async () => true },
        },
      });

      const rules: AlertRoutingRuleEntity[] = [
        {
          id: "wh-rule-1",
          name: "Global Fire Webhook",
          userId: null,
          siteId: SITE_A,
          zoneId: null,
          ruleCategory: "HAZARD",
          violationCode: "FIRE_SMOKE",
          minSeverity: "HIGH",
          channels: ["WEBHOOK"],
          schedules: [],
          webhookUrl: "https://hooks.example.com/safety-ops",
          isActive: true,
          priority: 10,
          createdBy: ADMIN_ID,
        },
        {
          id: "wh-rule-dup",
          name: "Duplicate same URL",
          userId: null,
          siteId: null,
          zoneId: null,
          ruleCategory: "HAZARD",
          violationCode: null,
          minSeverity: "HIGH",
          channels: ["WEBHOOK"],
          schedules: [],
          webhookUrl: "https://hooks.example.com/safety-ops",
          isActive: true,
          priority: 5,
          createdBy: null,
        },
      ];

      const service = new NotificationService(
        {
          findPreferencesByUserIds: async () => [],
          findActiveRoutingRulesForDispatch: async () => rules,
          createManyNotifications: async (rows: any[]) => {
            persistedRows.push(...rows);
            return { count: rows.length };
          },
          updateIncidentNotificationStatus: async () => {},
        } as unknown as NotificationRepository,
        undefined,
        undefined,
        new EmailTemplateService(),
        // Incident stub omits ruleCategory & zoneName (read-only incident-service compat)
        { getIncidentById: async () => ({ id: INCIDENT_ID, siteId: SITE_A, zoneId: ZONE_1 }) },
        { getIncidentRecipients: async () => [] },
        { isFeatureEnabled: async () => true },
        undefined,
        async () => null,
        { providerRegistry: customRegistry },
      );

      // 2 recipients + 2 matching rules with same webhookUrl -> MUST fire webhook ONLY ONCE!
      const resMulti = await service.dispatchIncidentNotification({
        incidentId: INCIDENT_ID,
        siteId: SITE_A,
        cameraCode: "CAM-FIRE-01",
        violationType: "FIRE_SMOKE",
        severity: NOTIFICATION_SEVERITY.CRITICAL,
        recipientUserIds: [USER_1, USER_2],
      });

      await new Promise((r) => setTimeout(r, 20));
      assert.equal(webhookDeliveries.length, 1, "Global webhook must fire once per incident");
      assert.equal(
        persistedRows.filter((r) => r.channel === NOTIFICATION_CHANNEL.WEBHOOK).length,
        1,
      );
      assert.ok(resMulti.channels.includes(NOTIFICATION_CHANNEL.WEBHOOK));

      // Empty recipientUserIds: [] -> global webhook MUST still fire!
      persistedRows.length = 0;
      webhookDeliveries.length = 0;
      const resEmpty = await service.dispatchIncidentNotification({
        incidentId: INCIDENT_ID,
        siteId: SITE_A,
        cameraCode: "CAM-FIRE-01",
        violationType: "FIRE_SMOKE",
        severity: NOTIFICATION_SEVERITY.CRITICAL,
        recipientUserIds: [],
      });

      await new Promise((r) => setTimeout(r, 20));
      assert.equal(resEmpty.dispatchedCount, 1);
      assert.equal(webhookDeliveries.length, 1);
      assert.equal(
        persistedRows[0].userId,
        ADMIN_ID || SYSTEM_BROADCAST_USER_ID,
      );
    });
  });

  describe("3. Zod Validation, BOLA Scoping, Secret Encryption & HTTP CRUD /routing-rules", () => {
    it("rejects invalid IANA timezones and invalid HH:mm schedules in Zod schema", () => {
      const badTz = createAlertRoutingRuleSchema.safeParse({
        name: "Bad TZ",
        channels: ["IN_APP"],
        schedules: [
          {
            daysOfWeek: [1, 2],
            startTime: "08:00",
            endTime: "17:00",
            timezone: "Mars/Olympus_Mons",
          },
        ],
      });
      assert.equal(badTz.success, false);

      const badTime = updateAlertRoutingRuleSchema.safeParse({
        schedules: [
          {
            daysOfWeek: [1],
            startTime: "25:99",
            endTime: "17:00",
            timezone: "Asia/Ho_Chi_Minh",
          },
        ],
      });
      assert.equal(badTime.success, false);
    });

    let server: http.Server | null = null;
    let baseUrl = "";
    let origPub = "";
    let adminToken = "";
    let officerToken = "";
    let officer2Token = "";
    const origAllowPrivate = (envConfig.webhook as any).allowPrivate;

    const inMemoryRules = new Map<string, AlertRoutingRuleEntity>();
    const origMethods = {
      findRoutingRules: notificationRepository.findRoutingRules.bind(notificationRepository),
      findRoutingRuleById: notificationRepository.findRoutingRuleById.bind(notificationRepository),
      createRoutingRule: notificationRepository.createRoutingRule.bind(notificationRepository),
      updateRoutingRule: notificationRepository.updateRoutingRule.bind(notificationRepository),
      deleteRoutingRule: notificationRepository.deleteRoutingRule.bind(notificationRepository),
      createAuditLog: notificationRepository.createAuditLog.bind(notificationRepository),
    };

    before(async () => {
      origPub = jwtConfig.publicKey;
      const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
        modulusLength: 2048,
        publicKeyEncoding: { type: "spki", format: "pem" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
      });
      jwtConfig.publicKey = publicKey;
      (envConfig.webhook as any).allowPrivate = true;

      adminToken = jwt.sign(
        {
          id: ADMIN_ID,
          role: ROLES.ADMIN,
          permissions: [
            PERMISSIONS.NOTIFICATION_READ,
            PERMISSIONS.NOTIFICATION_UPDATE,
          ],
          purpose: JWT_PURPOSE.ACCESS,
        },
        privateKey,
        { algorithm: "RS256", expiresIn: "15m" },
      );

      officerToken = jwt.sign(
        {
          id: USER_1,
          role: ROLES.SAFETY_OFFICER,
          siteId: SITE_A,
          siteIds: [SITE_A],
          permissions: [
            PERMISSIONS.NOTIFICATION_READ,
            PERMISSIONS.NOTIFICATION_UPDATE,
          ],
          purpose: JWT_PURPOSE.ACCESS,
        },
        privateKey,
        { algorithm: "RS256", expiresIn: "15m" },
      );

      officer2Token = jwt.sign(
        {
          id: USER_2,
          role: ROLES.SAFETY_OFFICER,
          siteId: SITE_B,
          siteIds: [SITE_B],
          permissions: [
            PERMISSIONS.NOTIFICATION_READ,
            PERMISSIONS.NOTIFICATION_UPDATE,
          ],
          purpose: JWT_PURPOSE.ACCESS,
        },
        privateKey,
        { algorithm: "RS256", expiresIn: "15m" },
      );

      (notificationRepository as any).createAuditLog = async () => null;
      (notificationRepository as any).createRoutingRule = async (data: any) => {
        const record: AlertRoutingRuleEntity = {
          id: crypto.randomUUID(),
          ...data,
          createdAt: new Date(),
          updatedAt: new Date(),
        };
        inMemoryRules.set(record.id, record);
        return record;
      };
      (notificationRepository as any).findRoutingRuleById = async (id: string) =>
        inMemoryRules.get(id) ?? null;
      (notificationRepository as any).updateRoutingRule = async (
        id: string,
        data: any,
      ) => {
        const existing = inMemoryRules.get(id)!;
        const updated = { ...existing, ...data, updatedAt: new Date() };
        inMemoryRules.set(id, updated);
        return updated;
      };
      (notificationRepository as any).deleteRoutingRule = async (id: string) => {
        inMemoryRules.delete(id);
      };
      (notificationRepository as any).findRoutingRules = async (
        dto: any,
        options?: { enforcedUserId?: string },
      ) => {
        let items = Array.from(inMemoryRules.values());
        if (options?.enforcedUserId) {
          items = items.filter((r) => r.userId === options.enforcedUserId);
        } else if (dto.userId !== undefined) {
          items = items.filter((r) =>
            dto.userId === "null" ? r.userId === null : r.userId === dto.userId,
          );
        }
        return {
          items,
          total: items.length,
          meta: { page: 1, limit: 20, total: items.length, totalPages: 1 },
        };
      };

      server = await new Promise<http.Server>((resolve) => {
        const s = notificationApp.listen(0, "127.0.0.1", () => resolve(s));
      });
      const { port } = server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${port}`;
    });

    after(async () => {
      jwtConfig.publicKey = origPub;
      (envConfig.webhook as any).allowPrivate = origAllowPrivate;
      Object.assign(notificationRepository, origMethods);
      if (server) {
        await new Promise<void>((resolve) => server!.close(() => resolve()));
      }
    });

    async function api(
      method: string,
      path: string,
      token: string,
      body?: unknown,
    ) {
      const headers: Record<string, string> = {
        authorization: `Bearer ${token}`,
      };
      if (envConfig.gateway.internalSecret) {
        headers[GATEWAY_HEADERS.INTERNAL_SECRET] =
          envConfig.gateway.internalSecret;
      }
      if (body !== undefined) {
        headers["content-type"] = "application/json";
      }
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      return { status: res.status, body: text ? JSON.parse(text) : null };
    }

    it("enforces BOLA scoping, encrypts webhookSecret without leaking plaintext, and runs SSRF validation", async () => {
      // 1. Non-admin cannot create global rule (userId: null) -> 403
      const globalForbidden = await api(
        "POST",
        "/api/v1/notifications/routing-rules",
        officerToken,
        {
          name: "Attempt Global",
          userId: null,
          channels: ["IN_APP"],
        },
      );
      assert.equal(globalForbidden.status, 403);

      // 2. Non-admin cannot create rule for unassigned site (SITE_B) -> 403
      const siteForbidden = await api(
        "POST",
        "/api/v1/notifications/routing-rules",
        officerToken,
        {
          name: "Attempt Site B",
          siteId: SITE_B,
          channels: ["IN_APP"],
        },
      );
      assert.equal(siteForbidden.status, 403);

      // 3. Admin creates global rule with webhookSecret -> secret encrypted, never returned in response
      (envConfig.webhook as any).allowPrivate = false;
      const ssrfBlocked = await api(
        "POST",
        "/api/v1/notifications/routing-rules",
        adminToken,
        {
          name: "Bad SSRF Webhook",
          userId: null,
          channels: ["WEBHOOK"],
          webhookUrl: "http://127.0.0.1:9999/steal",
        },
      );
      assert.equal(ssrfBlocked.status, 400);

      (envConfig.webhook as any).allowPrivate = true;
      const adminCreated = await api(
        "POST",
        "/api/v1/notifications/routing-rules",
        adminToken,
        {
          name: "Global Critical Webhook",
          userId: null,
          siteId: SITE_A,
          ruleCategory: "HAZARD",
          minSeverity: "HIGH",
          channels: ["WEBHOOK", "IN_APP"],
          webhookUrl: "http://127.0.0.1:9001/webhook",
          webhookSecret: "my_super_secret_webhook_key",
        },
      );
      assert.equal(adminCreated.status, 201);
      assert.equal(adminCreated.body.data.hasWebhookSecret, true);
      assert.equal(adminCreated.body.data.webhookSecret, undefined);
      assert.equal(adminCreated.body.data.webhookSecretEncrypted, undefined);

      const stored = inMemoryRules.get(adminCreated.body.data.id)!;
      assert.ok(stored.webhookSecretEncrypted);
      assert.notEqual(stored.webhookSecretEncrypted, "my_super_secret_webhook_key");
      assert.equal(
        decryptSecret(stored.webhookSecretEncrypted),
        "my_super_secret_webhook_key",
      );

      // 4. Non-admin creates own user-scoped rule for SITE_A -> 201
      const officerCreated = await api(
        "POST",
        "/api/v1/notifications/routing-rules",
        officerToken,
        {
          name: "My Night Shift Rule",
          siteId: SITE_A,
          channels: ["IN_APP", "EMAIL"],
          schedules: [
            {
              daysOfWeek: [1, 2, 3, 4, 5],
              startTime: "22:00",
              endTime: "06:00",
              timezone: "Asia/Ho_Chi_Minh",
            },
          ],
        },
      );
      assert.equal(officerCreated.status, 201);
      assert.equal(officerCreated.body.data.userId, USER_1);

      // 5. Officer 2 cannot update or delete Officer 1's rule -> 403
      const putForbidden = await api(
        "PUT",
        `/api/v1/notifications/routing-rules/${officerCreated.body.data.id}`,
        officer2Token,
        { name: "Hijacked" },
      );
      assert.equal(putForbidden.status, 403);

      const delForbidden = await api(
        "DELETE",
        `/api/v1/notifications/routing-rules/${officerCreated.body.data.id}`,
        officer2Token,
      );
      assert.equal(delForbidden.status, 403);

      // 6. Officer 1 lists only their own rules (global rule is hidden from non-admin list)
      const officerList = await api(
        "GET",
        "/api/v1/notifications/routing-rules",
        officerToken,
      );
      assert.equal(officerList.status, 200);
      assert.equal(officerList.body.data.length, 1);
      assert.equal(officerList.body.data[0].id, officerCreated.body.data.id);

      // 7. Officer 1 updates & deletes own rule -> 200
      const updated = await api(
        "PUT",
        `/api/v1/notifications/routing-rules/${officerCreated.body.data.id}`,
        officerToken,
        { priority: 50 },
      );
      assert.equal(updated.status, 200);
      assert.equal(updated.body.data.priority, 50);

      const deleted = await api(
        "DELETE",
        `/api/v1/notifications/routing-rules/${officerCreated.body.data.id}`,
        officerToken,
      );
      assert.equal(deleted.status, 200);
    });
  });

  describe("4. Regression Guards: Email Subject CRLF Sanitization & Single Subscriber Registration", () => {
    it("MailService.sendPpeViolationAlertEmail() strips CR/LF from displayName, violationType, siteName, and subject", async () => {
      const sentCalls: Array<{ subject: string; html: string }> = [];
      const mail = new MailService();
      mail.sendRaw = async (_to, subject, html) => {
        sentCalls.push({ subject, html });
      };

      await mail.sendPpeViolationAlertEmail("officer@ppe.local", {
        incidentId: INCIDENT_ID,
        violationType: "NO_HELMET\r\nBcc: evil@attacker.com",
        displayName: "Thiếu mũ\r\nX-Injected: yes",
        ruleCategory: "PPE\r\nReply-To: evil@attacker.com",
        severity: "CRITICAL",
        siteName: "Site A\r\nCc: attacker@evil.com",
        cameraCode: "CAM-01",
      });

      assert.equal(sentCalls.length, 1);
      assert.equal(/[\r\n]/.test(sentCalls[0].subject), false);
      assert.ok(sentCalls[0].subject.includes("Thiếu mũ X-Injected: yes"));
      assert.ok(sentCalls[0].subject.includes("Site A Cc: attacker@evil.com"));
    });

    it("src/server.ts calls notificationSubscriber.register() exactly once and NotificationSubscriber.register() is idempotent", async () => {
      const serverSrc = fs.readFileSync(
        path.resolve(__dirname, "../src/server.ts"),
        "utf8",
      );
      const registerCalls = serverSrc.match(/notificationSubscriber\.register\(\)/g) ?? [];
      assert.equal(
        registerCalls.length,
        1,
        `Expected exactly 1 notificationSubscriber.register() call in src/server.ts, found ${registerCalls.length}`,
      );

      let verifyMailCount = 0;
      const bus = new EventBusService();
      const sub = new NotificationSubscriber(
        {
          sendVerificationEmail: async () => {
            verifyMailCount++;
          },
        } as unknown as MailService,
        bus,
      );

      sub.register();
      sub.register();

      await bus.dispatchDirectly({
        id: "evt-idempotent-1",
        name: EVENT_NAMES.AUTH_USER_REGISTERED,
        payload: {
          userId: USER_1,
          email: "worker@ppe.local",
          verifyToken: "tok-123",
        },
        timestamp: Date.now(),
        source: "identity-service",
      });

      assert.equal(verifyMailCount, 1);
      await bus.close();
    });
  });
});
