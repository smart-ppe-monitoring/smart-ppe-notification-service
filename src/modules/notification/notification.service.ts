import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { jwtConfig } from "../../config/jwt.config";
import { envConfig } from "../../config/env.config";
import { JWT_PURPOSE } from "../../common/constants/jwt.constant";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import { buildTraceHeaders } from "../../common/helpers/trace-context.helper";
import { notificationsDispatchedTotal } from "../../common/observability";
import {
  ListNotificationsDto,
  ListNotificationsResponseDto,
  UnreadCountResponseDto,
  DispatchIncidentNotificationDto,
  DispatchIncidentNotificationResultDto,
  DispatchIncidentCommentNotificationDto,
  DispatchIncidentCommentNotificationResultDto,
  NotificationPreferenceDto,
  UpdateNotificationPreferenceDto,
  SendNotificationDto,
  BroadcastNotificationDto,
  ListEmailsDto,
  ListEmailsResponseDto,
  CreateNotificationTemplateDto,
  UpdateNotificationTemplateDto,
  ListNotificationTemplatesDto,
  ListNotificationTemplatesResponseDto,
  PreviewNotificationTemplateDto,
  PreviewNotificationTemplateResponseDto,
  TestSendNotificationTemplateDto,
  CreateAlertRoutingRuleDto,
  UpdateAlertRoutingRuleDto,
  ListAlertRoutingRulesDto,
  AlertRoutingRuleItemDto,
  ListAlertRoutingRulesResponseDto,
} from "./notification.dto";
import { NotificationRepository, notificationRepository } from "./notification.repository";
import {
  ChannelDispatchPayload,
  ChannelProviderRegistry,
  INotificationChannelProvider,
  channelProviderRegistry,
  createDefaultChannelProviderRegistry,
} from "./providers";
import {
  AlertRoutingEngine,
  AlertRoutingRuleEntity,
  alertRoutingEngine,
} from "./alert-routing.engine";
import {
  RuleCatalogCacheService,
  ruleCatalogCacheService,
} from "../../common/services/rule-catalog-cache.service";
import {
  decryptSecret,
  encryptSecret,
} from "../../common/helpers/crypto.helper";
import type { RuleScheduleItem } from "../../common/constants/rule-catalog.constant";
import { mailService, MailService } from "../../common/services/mail.service";
import { sseManagerService, SseManagerService } from "../../common/services/sse-manager.service";
import { EmailTemplateService } from "../../common/services/email-template.service";
import {
  zaloBotService,
  DispatchZaloResult,
  PpeViolationZaloPayload,
  ZaloEvidenceAsset,
} from "../zalo-bot/zalo-bot.service";
import {
  defaultInternalEvidenceFetcher,
  type InternalEvidenceFetcher,
} from "../zalo-bot/zalo-evidence.fetcher";
import { UserZaloBindingRecord } from "../zalo-bot/zalo-bot.repository";
import {
  systemConfigCacheService,
  SystemConfigCacheService,
} from "../../common/services/system-config-cache.service";
import { FEATURE_FLAGS } from "../../common/constants/system-config.constant";
import {
  escapeHtml,
  maskEmail,
  renderTemplateString,
  sanitizeBasicHtml,
} from "../../common/helpers/template.helper";
import {
  assertSafeEvidenceUrl,
  assertSafePublicUrl,
  isSafeInternalEvidencePath,
  isTrustedMinioEvidenceUrl,
} from "../../common/helpers/url.helper";
import { isUuid } from "../../common/helpers/uuid.helper";
import { isAutomatedTestRuntime } from "../../common/helpers/runtime.helper";
import { redactBotToken } from "../../common/services/zalo-bot.client";
import { GATEWAY_HEADERS } from "../../common/constants/gateway.constant";
import { ROLES } from "../../common/constants/role.constant";
import {
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  NOTIFICATION_STATUS,
  NOTIFICATION_TEMPLATE_CODE,
  SEVERITY_WEIGHT,
  DEFAULT_PREFERENCES,
  SUPPORTED_PREFERENCE_CHANNELS,
  DEFAULT_EMAIL_SUBJECTS,
  EMAIL_STATUS,
  EMAIL_TEMPLATE_KEY,
  SYSTEM_BROADCAST_USER_ID,
  NotificationChannel,
  NotificationSeverity,
} from "../../common/constants/notification.constant";
import {
  AUDIT_ACTION,
  AUDIT_TARGET_TYPE,
} from "../../common/constants/audit-log.constant";

export interface IncidentClient {
  getIncidentById(incidentId: string): Promise<any | null>;
}

export interface IdentityRecipient {
  id: string;
  email?: string | null;
  fullName?: string | null;
  role?: string | null;
}

export interface IdentityClient {
  getIncidentRecipients(siteId?: string): Promise<IdentityRecipient[]>;
  getActiveRecipientIds?(): Promise<string[] | null>;
}

export interface ZaloBotDispatcher {
  isConfigured?(): boolean;
  findBindingByUserId(userId: string): Promise<UserZaloBindingRecord | null>;
  findBindingsByUserIds(userIds: string[]): Promise<UserZaloBindingRecord[]>;
  preloadEvidenceAsset?(data: {
    incidentId: string;
    evidenceUrl?: string;
    referenceEvidenceUrl?: string;
  }): Promise<ZaloEvidenceAsset | null>;
  dispatchPpeViolationAlert(
    chatId: string,
    data: PpeViolationZaloPayload,
  ): Promise<DispatchZaloResult>;
  dispatchGenericMessage(
    chatId: string,
    params: {
      title: string;
      content: string;
      severity?: string;
      actionUrl?: string;
    },
  ): Promise<DispatchZaloResult>;
}

export { isAutomatedTestRuntime };

const IDENTITY_RECIPIENTS_CACHE_TTL_MS = 30_000;
const identityRecipientsCache = new Map<
  string,
  { expiresAt: number; data: IdentityRecipient[] }
>();
let identityActiveRecipientIdsCache: {
  expiresAt: number;
  data: string[];
} | null = null;

/**
 * Gọi Identity Service nội bộ (cursor-paginated) để lấy toàn bộ UUID user đang hoạt động
 * phục vụ lưu inbox broadcast (trả null nếu lỗi để caller fallback về DB cục bộ).
 */
export async function fetchActiveRecipientIdsFromIdentity(options: {
  baseUrl: string;
  internalToken: string;
  gatewaySecret?: string;
  fetchImpl?: typeof fetch;
  pageLimit?: number;
  maxPages?: number;
}): Promise<string[] | null> {
  const {
    baseUrl,
    internalToken,
    gatewaySecret,
    fetchImpl = fetch,
    pageLimit = 1000,
    maxPages = 200,
  } = options;
  if (!baseUrl || !internalToken) return null;

  const headers: Record<string, string> = {
    Accept: "application/json",
    [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: internalToken,
  };
  if (gatewaySecret) {
    headers[GATEWAY_HEADERS.INTERNAL_SECRET] = gatewaySecret;
  }

  const collected: string[] = [];
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const limit = Math.min(Math.max(pageLimit, 1), 1000);
  let cursor: string | undefined;

  for (let page = 0; page < maxPages; page++) {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (cursor) qs.set("cursor", cursor);

    const res = await fetchImpl(
      `${normalizedBase}/api/v1/users/internal/active-recipient-ids?${qs.toString()}`,
      {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(4000),
      },
    );
    if (!res.ok) {
      return null;
    }

    const body = (await res.json()) as any;
    const payload = body?.data ?? body;
    const rawIds = Array.isArray(payload?.ids) ? payload.ids : null;
    if (!rawIds) {
      return null;
    }

    for (const id of rawIds) {
      if (typeof id === "string" && isUuid(id)) {
        collected.push(id);
      }
    }

    const nextCursor =
      typeof payload?.nextCursor === "string" && isUuid(payload.nextCursor)
        ? payload.nextCursor
        : null;
    if (!nextCursor || nextCursor === cursor) {
      break;
    }
    cursor = nextCursor;
  }

  return Array.from(new Set(collected));
}

export const defaultIncidentClient: IncidentClient = {
  async getIncidentById(incidentId: string): Promise<{ id: string } | null> {
    if (!incidentId || !isUuid(incidentId)) {
      return null;
    }

    const baseUrl = envConfig.incident.serviceUrl;
    if (!baseUrl || isAutomatedTestRuntime()) {
      return { id: incidentId };
    }

    try {
      const headers: Record<string, string> = buildTraceHeaders({
        Accept: "application/json",
      });
      if (envConfig.gateway.internalSecret) {
        headers[GATEWAY_HEADERS.INTERNAL_SECRET] = envConfig.gateway.internalSecret;
      }
      if (envConfig.internalService.token) {
        headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN] =
          envConfig.internalService.token;
      }

      const res = await fetch(
        `${baseUrl.replace(/\/+$/, "")}/api/v1/incidents/internal/${encodeURIComponent(incidentId)}`,
        {
          method: "GET",
          headers,
          signal: AbortSignal.timeout(3000),
        },
      );

      if (res.status === 404) {
        return null;
      }
      if (!res.ok) {
        throw new AppError(
          `Không thể xác minh sự cố từ Incident Service (HTTP ${res.status})`,
          503,
          ERROR_CODE.SERVICE_UNAVAILABLE,
        );
      }
      const data = (await res.json()) as any;
      return data?.data || data || null;
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }
      throw new AppError(
        "Incident Service tạm thời không khả dụng để xác minh sự cố",
        503,
        ERROR_CODE.SERVICE_UNAVAILABLE,
      );
    }
  },
};

export const defaultIdentityClient: IdentityClient = {
  async getIncidentRecipients(siteId?: string): Promise<IdentityRecipient[]> {
    const baseUrl = envConfig.identity.serviceUrl;
    if (!baseUrl || !envConfig.internalService.token || isAutomatedTestRuntime()) {
      return [];
    }

    const cacheKey = siteId || "__ALL__";
    const cached = identityRecipientsCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.data;
    }

    try {
      const headers: Record<string, string> = buildTraceHeaders({
        Accept: "application/json",
        [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]:
          envConfig.internalService.token,
      });
      if (envConfig.gateway.internalSecret) {
        headers[GATEWAY_HEADERS.INTERNAL_SECRET] =
          envConfig.gateway.internalSecret;
      }

      const query = siteId ? `?siteId=${encodeURIComponent(siteId)}` : "";
      const res = await fetch(
        `${baseUrl.replace(/\/+$/, "")}/api/v1/users/internal/incident-recipients${query}`,
        {
          method: "GET",
          headers,
          signal: AbortSignal.timeout(3000),
        },
      );

      if (!res.ok) {
        return cached?.data || [];
      }

      const body = (await res.json()) as any;
      const rows = Array.isArray(body?.data) ? body.data : [];
      const parsed: IdentityRecipient[] = rows
        .filter((u: any) => u && typeof u.id === "string" && isUuid(u.id))
        .map((u: any) => ({
          id: u.id,
          email: u.email || null,
          fullName: u.fullName || null,
          role: u.role || null,
        }));

      identityRecipientsCache.set(cacheKey, {
        expiresAt: Date.now() + IDENTITY_RECIPIENTS_CACHE_TTL_MS,
        data: parsed,
      });

      return parsed;
    } catch {
      return cached?.data || [];
    }
  },

  async getActiveRecipientIds(): Promise<string[] | null> {
    const baseUrl = envConfig.identity.serviceUrl;
    if (
      !baseUrl ||
      !envConfig.internalService.token ||
      isAutomatedTestRuntime()
    ) {
      return null;
    }

    if (
      identityActiveRecipientIdsCache &&
      identityActiveRecipientIdsCache.expiresAt > Date.now()
    ) {
      return identityActiveRecipientIdsCache.data;
    }

    try {
      const ids = await fetchActiveRecipientIdsFromIdentity({
        baseUrl,
        internalToken: envConfig.internalService.token,
        gatewaySecret: envConfig.gateway.internalSecret,
      });
      if (!ids) {
        return identityActiveRecipientIdsCache?.data ?? null;
      }
      identityActiveRecipientIdsCache = {
        expiresAt: Date.now() + IDENTITY_RECIPIENTS_CACHE_TTL_MS,
        data: ids,
      };
      return ids;
    } catch {
      return identityActiveRecipientIdsCache?.data ?? null;
    }
  },
};

export class NotificationService {
  private readonly repository: NotificationRepository;
  private readonly mail: MailService;
  private readonly sse: SseManagerService;
  private readonly emailTemplateService: EmailTemplateService;
  private readonly incidentClient: IncidentClient;
  private readonly identityClient: IdentityClient;
  private readonly systemConfigCache: Pick<
    SystemConfigCacheService,
    "isFeatureEnabled"
  >;
  private readonly zaloBot: ZaloBotDispatcher;
  private readonly evidenceFetcher: InternalEvidenceFetcher;
  private readonly hasCustomEvidenceFetcher: boolean;
  private readonly providerRegistry: ChannelProviderRegistry;
  private readonly hasCustomProviderRegistry: boolean;
  private readonly alertRoutingEngine: AlertRoutingEngine;
  private readonly ruleCatalogCache: RuleCatalogCacheService;

  constructor(
    repository?: NotificationRepository,
    mail?: MailService,
    sse?: SseManagerService,
    emailTemplateService?: EmailTemplateService,
    incidentClient?: IncidentClient,
    identityClient?: IdentityClient,
    systemConfigCache?: Pick<SystemConfigCacheService, "isFeatureEnabled">,
    zaloBot?: ZaloBotDispatcher,
    evidenceFetcher?: InternalEvidenceFetcher,
    deps?: {
      providerRegistry?: ChannelProviderRegistry;
      alertRoutingEngine?: AlertRoutingEngine;
      ruleCatalogCache?: RuleCatalogCacheService;
    },
  ) {
    this.repository = repository || notificationRepository;
    this.mail = mail || mailService;
    this.sse = sse || sseManagerService;
    this.emailTemplateService =
      emailTemplateService || new EmailTemplateService();
    this.incidentClient = incidentClient || defaultIncidentClient;
    this.identityClient = identityClient || defaultIdentityClient;
    this.systemConfigCache = systemConfigCache || systemConfigCacheService;
    this.zaloBot = zaloBot || zaloBotService;
    this.hasCustomEvidenceFetcher = Boolean(evidenceFetcher);
    this.evidenceFetcher = evidenceFetcher || defaultInternalEvidenceFetcher;
    this.hasCustomProviderRegistry = Boolean(deps?.providerRegistry);
    this.providerRegistry =
      deps?.providerRegistry ||
      createDefaultChannelProviderRegistry({
        sse: this.sse,
        mail: this.mail,
        emailTemplateService: this.emailTemplateService,
        zaloBot: this.zaloBot,
        systemConfigCache: this.systemConfigCache,
      });
    this.alertRoutingEngine = deps?.alertRoutingEngine || alertRoutingEngine;
    this.ruleCatalogCache = deps?.ruleCatalogCache || ruleCatalogCacheService;
  }

  getChannelProviderRegistry(): ChannelProviderRegistry {
    return this.providerRegistry;
  }

  registerChannelProvider(provider: INotificationChannelProvider): this {
    this.providerRegistry.register(provider);
    return this;
  }

  private resolveChannelProvider(
    channel: string,
  ): INotificationChannelProvider | undefined {
    return (
      this.providerRegistry.get(channel) ??
      (this.hasCustomProviderRegistry
        ? undefined
        : channelProviderRegistry.get(channel))
    );
  }

  private async isNotificationsEnabled(): Promise<boolean> {
    return this.systemConfigCache.isFeatureEnabled(
      FEATURE_FLAGS.NOTIFICATIONS_ENABLED,
      true,
    );
  }

  private async assertNotificationsEnabled(): Promise<void> {
    const enabled = await this.isNotificationsEnabled();
    if (!enabled) {
      throw new AppError(
        "Hệ thống gửi thông báo và email tự động đang tạm tắt bởi Quản trị viên",
        403,
        ERROR_CODE.FEATURE_DISABLED,
      );
    }
  }

  // ─────────────────────────────────────────────
  // SSE Realtime Stream Ticket & Stream
  // ─────────────────────────────────────────────

  createStreamTicket(user?: {
    id?: string;
    email?: string | null;
    role?: string;
    roleId?: string;
    permissions?: string[];
  }): { ticket: string; expiresIn: number } {
    if (!user || !user.id) {
      throw new AppError("Chưa xác thực người dùng", 401, ERROR_CODE.UNAUTHORIZED);
    }

    const ticket = jwt.sign(
      {
        id: user.id,
        email: user.email,
        role: user.role,
        roleId: user.roleId,
        ...(Array.isArray(user.permissions)
          ? { permissions: user.permissions }
          : {}),
        purpose: JWT_PURPOSE.SSE_STREAM_TICKET,
      },
      jwtConfig.tempSecret,
      { expiresIn: "60s" },
    );

    return { ticket, expiresIn: 60 };
  }

  // ─────────────────────────────────────────────
  // PPE Incident Notification Dispatch (BE-08)
  // ─────────────────────────────────────────────

  /**
   * Kích hoạt phát cảnh báo thông báo sự cố vi phạm PPE cho cán bộ an toàn (D08.pdf)
   * Tự động kiểm tra Preferences của từng user, render nội dung và phát đa kênh (Realtime SSE + Email).
   */
  async dispatchIncidentNotification(
    dto: DispatchIncidentNotificationDto,
    actorContext?: {
      id?: string;
      role?: string;
      siteId?: string | null;
      siteIds?: string[];
    },
  ): Promise<DispatchIncidentNotificationResultDto> {
    if (!(await this.isNotificationsEnabled())) {
      return {
        incidentId: dto.incidentId,
        dispatchedCount: 0,
        channels: [],
        notifications: [],
      };
    }

    const severity = (dto.severity || NOTIFICATION_SEVERITY.NORMAL).toUpperCase() as NotificationSeverity;
    const severityWeight = SEVERITY_WEIGHT[severity] || 2;

    // SEC-34: Xác thực sự cố tồn tại từ smart-ppe-incident-service
    const incident = await this.incidentClient.getIncidentById(dto.incidentId);
    if (!incident) {
      throw new AppError(
        `Không tìm thấy sự cố hợp lệ với incidentId: ${dto.incidentId}`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    if (incident.siteId && dto.siteId && incident.siteId !== dto.siteId) {
      throw new AppError(
        "siteId không khớp với công trường của sự cố đã đăng ký",
        422,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const effectiveSiteId: string | undefined = incident.siteId || dto.siteId;
    const effectiveZoneId: string | undefined =
      dto.zoneId || incident.zoneId || undefined;
    const effectiveZoneName: string | undefined =
      dto.zoneName || incident.zone?.name || incident.zoneName || undefined;
    const effectiveSiteName: string | undefined =
      dto.siteName || incident.site?.name || incident.siteName || undefined;
    const detectedAtDate =
      dto.detectedAt instanceof Date
        ? dto.detectedAt
        : new Date(dto.detectedAt || incident.detectedAt || Date.now());

    // User-facing route (/trigger-incident): bắt buộc xác thực phạm vi site & chặn ghi đè danh sách nhận / ảnh ngoài
    if (actorContext) {
      if (!incident.siteId) {
        throw new AppError(
          "Không xác định được công trường của sự cố để phát cảnh báo",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }

      if (actorContext.role !== ROLES.ADMIN) {
        const allowedSites = new Set<string>([
          ...(actorContext.siteId ? [actorContext.siteId] : []),
          ...(Array.isArray(actorContext.siteIds) ? actorContext.siteIds : []),
        ]);
        if (!allowedSites.has(incident.siteId)) {
          throw new AppError(
            "Bạn không có quyền phát cảnh báo cho sự cố thuộc công trường này",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }

      const isTrustedUserEvidence = (url?: string): boolean => {
        if (!url) return true;
        return (
          isSafeInternalEvidencePath(url) ||
          isTrustedMinioEvidenceUrl(
            url,
            envConfig.minio.endpoint,
            envConfig.minio.bucketEvidences,
          )
        );
      };
      if (
        !isTrustedUserEvidence(dto.evidenceUrl) ||
        !isTrustedUserEvidence(dto.referenceEvidenceUrl)
      ) {
        throw new AppError(
          "URL bằng chứng không thuộc đường dẫn nội bộ hoặc MinIO đáng tin cậy",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    // 1. Xác định danh sách người nhận (Safety Officers / Safety Managers / Admins)
    // Nếu không truyền tường minh `recipientUserIds` (undefined), tự động tra cứu từ Identity Service theo `effectiveSiteId`.
    let resolvedUsers: IdentityRecipient[] = [];
    let rawRecipientIds = dto.recipientUserIds;
    if (rawRecipientIds === undefined || actorContext) {
      resolvedUsers = await this.identityClient.getIncidentRecipients(effectiveSiteId);
      if (rawRecipientIds === undefined) {
        rawRecipientIds = resolvedUsers.map((u) => u.id);
      } else if (actorContext && actorContext.role !== ROLES.ADMIN) {
        // Non-admin không được ép gửi thông báo tới user không có thẩm quyền ở công trường này
        const allowedRecipientSet = new Set(resolvedUsers.map((u) => u.id));
        rawRecipientIds = rawRecipientIds.filter((uid) => allowedRecipientSet.has(uid));
      }
    }

    // SEC-21: Loại bỏ các ID trùng lặp để ngăn chặn Resource Flooding & Notification Bombing
    const recipientIds = Array.from(new Set(rawRecipientIds || []));

    // SEC-31: Xác thực evidenceUrl & referenceEvidenceUrl chống tấn công SSRF & DNS Rebinding
    const safeEvidenceOptions = {
      minioEndpoint: envConfig.minio.endpoint,
      bucketName: envConfig.minio.bucketEvidences,
    };
    if (dto.evidenceUrl) {
      await assertSafeEvidenceUrl(dto.evidenceUrl, safeEvidenceOptions);
    }
    if (dto.referenceEvidenceUrl) {
      await assertSafeEvidenceUrl(dto.referenceEvidenceUrl, safeEvidenceOptions);
    }

    // 2. SEC-06: Tra cứu thông tin người dùng nhận tin để lấy email thực từ Identity Service
    // Trên user-facing route (actorContext != undefined), bỏ qua email tự khai báo từ client để chống spoofing.
    const emailMap = new Map<string, string>();
    resolvedUsers.forEach((u) => {
      if (u.id && u.email) emailMap.set(u.id, u.email);
    });
    if (!actorContext && dto.recipientEmails && typeof dto.recipientEmails === "object") {
      if (Array.isArray(dto.recipientEmails)) {
        dto.recipientEmails.forEach((email, idx) => {
          if (recipientIds[idx]) emailMap.set(recipientIds[idx], email);
        });
      } else {
        Object.entries(dto.recipientEmails).forEach(([uid, email]) => {
          if (typeof email === "string") emailMap.set(uid, email);
        });
      }
    }
    if (!actorContext && Array.isArray(dto.recipientUsers)) {
      dto.recipientUsers.forEach((u) => {
        if (u.id && u.email) emailMap.set(u.id, u.email);
      });
    }

    const users: Array<{ id: string; email?: string }> = recipientIds.map((id) => {
      const explicitEmail = emailMap.get(id);
      if (explicitEmail) {
        return { id, email: explicitEmail };
      }
      // SEC-06: Trong môi trường production, tuyệt đối không bịa email giả với domain .local
      // để tránh 100% hard bounce làm nhà cung cấp email (Resend/SES) khóa tài khoản.
      if (envConfig.nodeEnv === "production") {
        return { id, email: undefined };
      }
      // Trong dev / test, cho phép fallback để mock unit test hoạt động
      return { id, email: `${id}@smart-ppe.local` };
    });
    const userMap = new Map<string, { id: string; email?: string }>(
      users.map((u: { id: string; email?: string }) => [u.id, u]),
    );

    // 3. Nội suy nội dung cảnh báo động từ SafetyRuleCatalog + bảo toàn camera identifier & giới hạn VarChar(255)
    const formattedAlert = await this.ruleCatalogCache.formatDynamicIncidentAlert({
      violationType: dto.violationType,
      ruleCategory: dto.ruleCategory,
      incidentRuleCategory: incident.ruleCategory,
      severity,
      cameraId: dto.cameraId || incident.cameraId,
      cameraCode: dto.cameraCode || incident.cameraCode,
      zoneName: effectiveZoneName,
      siteName: effectiveSiteName,
      detectedAt: detectedAtDate,
      description: dto.description,
    });
    const title = formattedAlert.title;
    const content = formattedAlert.content;

    // 4. Lấy cấu hình NotificationPreference & AlertRoutingRules và đánh giá định tuyến
    const [userPrefMap, activeRoutingRules, webhooksFeatureEnabled] =
      await Promise.all([
        recipientIds.length > 0
          ? this.loadUserPreferenceMap(recipientIds)
          : Promise.resolve(new Map()),
        this.repository.findActiveRoutingRulesForDispatch
          ? this.repository
              .findActiveRoutingRulesForDispatch({
                siteId: effectiveSiteId,
                zoneId: effectiveZoneId,
                userIds: recipientIds,
              })
              .catch(() => [])
          : Promise.resolve([]),
        this.systemConfigCache.isFeatureEnabled(
          FEATURE_FLAGS.WEBHOOKS_ENABLED,
          true,
        ),
      ]);

    const routingEvaluation = this.alertRoutingEngine.evaluate({
      context: {
        incidentId: dto.incidentId,
        siteId: effectiveSiteId,
        zoneId: effectiveZoneId,
        ruleCategory: formattedAlert.ruleCategory,
        violationCode: formattedAlert.violationCode,
        severity,
        detectedAt: detectedAtDate,
      },
      rules: activeRoutingRules,
      recipientIds,
      userPrefMap,
      requestedChannels: dto.channels,
      webhooksFeatureEnabled,
    });

    if (
      recipientIds.length === 0 &&
      routingEvaluation.globalWebhookDeliveries.length === 0
    ) {
      return {
        incidentId: dto.incidentId,
        dispatchedCount: 0,
        channels: [],
        notifications: [],
      };
    }

    const notificationsToCreate: Array<{
      userId: string;
      incidentId: string;
      templateId: null;
      channel: string;
      title: string;
      content: string;
      severity: string;
      status: string;
      sentAt: Date | null;
    }> = [];

    const dispatchedResult: Array<{
      id: string;
      userId: string;
      channel: string;
      status: string;
    }> = [];

    const usedChannels = new Set<string>();

    // 4b. Xác định danh sách người nhận đủ điều kiện EMAIL và ZALO_BOT để preload evidence asset đúng 1 lần
    const emailEligibleUserIds = new Set<string>();
    const zaloEligibleUserIds: string[] = [];
    for (const userId of recipientIds) {
      const plan = routingEvaluation.recipientPlans.get(userId);
      if (!plan) continue;
      const user = userMap.get(userId);
      if (plan.channels.includes(NOTIFICATION_CHANNEL.EMAIL) && user?.email) {
        emailEligibleUserIds.add(userId);
      }
      if (plan.channels.includes(NOTIFICATION_CHANNEL.ZALO_BOT)) {
        zaloEligibleUserIds.push(userId);
      }
    }

    const zaloBindingMap = new Map<string, UserZaloBindingRecord>();
    if (zaloEligibleUserIds.length > 0) {
      const bindings = await this.zaloBot.findBindingsByUserIds(zaloEligibleUserIds);
      for (const b of bindings) {
        zaloBindingMap.set(b.userId, b);
      }
    }

    // 4c. Tải trước ảnh bằng chứng nội bộ đúng 1 lần theo URL duy nhất để dùng chung cho cả Email (CID) và Zalo Bot
    const isInternalEvidenceSource = (url?: string): url is string =>
      Boolean(
        url &&
          (isSafeInternalEvidencePath(url) ||
            isTrustedMinioEvidenceUrl(
              url,
              envConfig.minio.endpoint,
              envConfig.minio.bucketEvidences,
            )),
      );

    const preloadedAssetCache = new Map<string, Promise<ZaloEvidenceAsset | null>>();
    const fetchEvidenceOnce = (url: string): Promise<ZaloEvidenceAsset | null> => {
      const existing = preloadedAssetCache.get(url);
      if (existing) return existing;
      const promise = this.evidenceFetcher(url, dto.incidentId).catch(() => null);
      preloadedAssetCache.set(url, promise);
      return promise;
    };

    const hasEmailRecipients = emailEligibleUserIds.size > 0;
    const hasZaloRecipients = zaloBindingMap.size > 0;
    const primaryZaloUrl = dto.evidenceUrl || dto.referenceEvidenceUrl;

    let preloadedZaloAsset: ZaloEvidenceAsset | null | undefined;
    const useCustomZaloPreloader =
      hasZaloRecipients &&
      !this.hasCustomEvidenceFetcher &&
      this.zaloBot !== zaloBotService &&
      typeof this.zaloBot.preloadEvidenceAsset === "function";

    if (
      useCustomZaloPreloader &&
      this.zaloBot.preloadEvidenceAsset &&
      (dto.evidenceUrl || dto.referenceEvidenceUrl)
    ) {
      preloadedZaloAsset = await this.zaloBot
        .preloadEvidenceAsset({
          incidentId: dto.incidentId,
          evidenceUrl: dto.evidenceUrl,
          referenceEvidenceUrl: dto.referenceEvidenceUrl,
        })
        .catch(() => null);
      if (primaryZaloUrl && isInternalEvidenceSource(primaryZaloUrl)) {
        preloadedAssetCache.set(
          primaryZaloUrl,
          Promise.resolve(preloadedZaloAsset ?? null),
        );
      }
    }

    const needEmailEvidence =
      hasEmailRecipients && isInternalEvidenceSource(dto.evidenceUrl);
    const needEmailReference =
      hasEmailRecipients && isInternalEvidenceSource(dto.referenceEvidenceUrl);
    const needZaloEvidence =
      hasZaloRecipients &&
      !useCustomZaloPreloader &&
      (this.zaloBot.isConfigured ? this.zaloBot.isConfigured() : true) &&
      isInternalEvidenceSource(primaryZaloUrl);

    const [
      preloadedEmailEvidenceAsset,
      preloadedEmailReferenceAsset,
      resolvedZaloAsset,
    ] = await Promise.all([
      needEmailEvidence && dto.evidenceUrl
        ? fetchEvidenceOnce(dto.evidenceUrl)
        : Promise.resolve<ZaloEvidenceAsset | null | undefined>(undefined),
      needEmailReference && dto.referenceEvidenceUrl
        ? fetchEvidenceOnce(dto.referenceEvidenceUrl)
        : Promise.resolve<ZaloEvidenceAsset | null | undefined>(undefined),
      needZaloEvidence && primaryZaloUrl
        ? fetchEvidenceOnce(primaryZaloUrl)
        : Promise.resolve<ZaloEvidenceAsset | null | undefined>(undefined),
    ]);

    if (needZaloEvidence) {
      preloadedZaloAsset = resolvedZaloAsset ?? null;
    }

    const baseIncidentAlert = {
      incidentId: dto.incidentId,
      violationType: formattedAlert.violationCode,
      ruleCategory: formattedAlert.ruleCategory,
      displayName: formattedAlert.displayName,
      severity,
      siteId: effectiveSiteId,
      zoneId: effectiveZoneId,
      cameraId: dto.cameraId || incident.cameraId,
      cameraCode: dto.cameraCode || incident.cameraCode,
      siteName: effectiveSiteName,
      zoneName: effectiveZoneName,
      detectedAt: detectedAtDate,
      evidenceUrl: dto.evidenceUrl,
      referenceEvidenceUrl: dto.referenceEvidenceUrl,
      description: dto.description,
      renderedSummary: formattedAlert.renderedTemplate,
    };

    // 5. Điều phối toàn bộ kênh theo ChannelProviderRegistry (không hardcode logic nhánh kênh)
    const deferredDeliveries: Array<() => void> = [];
    const deferredSseDispatches: Array<() => void> = [];

    for (const userId of recipientIds) {
      const plan = routingEvaluation.recipientPlans.get(userId);
      if (!plan) continue;
      const user = userMap.get(userId);

      for (const channel of plan.channels) {
        const provider = this.resolveChannelProvider(channel);
        if (!provider) {
          console.warn(
            `[NotificationService] Bỏ qua kênh chưa đăng ký provider: ${channel}`,
          );
          continue;
        }

        if (channel === NOTIFICATION_CHANNEL.EMAIL && !user?.email) {
          continue;
        }

        const zaloBinding =
          channel === NOTIFICATION_CHANNEL.ZALO_BOT
            ? zaloBindingMap.get(userId)
            : undefined;
        if (
          channel === NOTIFICATION_CHANNEL.ZALO_BOT &&
          !zaloBinding?.chatId
        ) {
          continue;
        }

        if (
          channel === NOTIFICATION_CHANNEL.IN_APP ||
          channel === NOTIFICATION_CHANNEL.WEB
        ) {
          const dispatchId = crypto.randomUUID();
          notificationsToCreate.push({
            userId,
            incidentId: dto.incidentId,
            templateId: null,
            channel,
            title,
            content,
            severity,
            status: NOTIFICATION_STATUS.SENT,
            sentAt: new Date(),
          });
          dispatchedResult.push({
            id: dispatchId,
            userId,
            channel,
            status: NOTIFICATION_STATUS.SENT,
          });
          usedChannels.add(channel);

          const ssePayload: ChannelDispatchPayload = {
            notificationId: dispatchId,
            userId,
            incidentId: dto.incidentId,
            title,
            content,
            severity,
            channel,
            incidentAlert: baseIncidentAlert,
          };
          deferredSseDispatches.push(() => {
            notificationsDispatchedTotal.inc({ channel, status: "sent" });
            void Promise.resolve(provider.dispatch(ssePayload)).catch(() => {});
          });
          continue;
        }

        if (channel === NOTIFICATION_CHANNEL.WEBHOOK) {
          for (const wh of plan.userWebhookConfigs) {
            let decryptedSecret: string | undefined;
            if (wh.secretEncrypted) {
              try {
                decryptedSecret = decryptSecret(wh.secretEncrypted);
              } catch {
                decryptedSecret = undefined;
              }
            }
            const dispatchId = crypto.randomUUID();
            notificationsToCreate.push({
              userId,
              incidentId: dto.incidentId,
              templateId: null,
              channel,
              title,
              content,
              severity,
              status: NOTIFICATION_STATUS.PENDING,
              sentAt: null,
            });
            dispatchedResult.push({
              id: dispatchId,
              userId,
              channel,
              status: NOTIFICATION_STATUS.PENDING,
            });
            usedChannels.add(channel);

            const whPayload: ChannelDispatchPayload = {
              notificationId: dispatchId,
              userId,
              incidentId: dto.incidentId,
              title,
              content,
              severity,
              channel,
              webhookConfig: {
                url: wh.url,
                ...(decryptedSecret ? { secret: decryptedSecret } : {}),
              },
              incidentAlert: baseIncidentAlert,
            };
            deferredDeliveries.push(() => {
              Promise.resolve(provider.dispatch(whPayload))
                .then((res) => {
                  const ok = res.status === "SENT";
                  notificationsDispatchedTotal.inc({
                    channel,
                    status: ok ? "sent" : "failed",
                  });
                  return this.repository.updateIncidentNotificationStatus?.(
                    dto.incidentId,
                    userId,
                    channel,
                    ok
                      ? NOTIFICATION_STATUS.SENT
                      : NOTIFICATION_STATUS.FAILED,
                  );
                })
                .catch(() => {
                  notificationsDispatchedTotal.inc({ channel, status: "failed" });
                  return this.repository.updateIncidentNotificationStatus?.(
                    dto.incidentId,
                    userId,
                    channel,
                    NOTIFICATION_STATUS.FAILED,
                  );
                })
                .catch(() => undefined);
            });
          }
          continue;
        }

        const dispatchId = crypto.randomUUID();
        notificationsToCreate.push({
          userId,
          incidentId: dto.incidentId,
          templateId: null,
          channel,
          title,
          content,
          severity,
          status: NOTIFICATION_STATUS.PENDING,
          sentAt: null,
        });
        dispatchedResult.push({
          id: dispatchId,
          userId,
          channel,
          status: NOTIFICATION_STATUS.PENDING,
        });
        usedChannels.add(channel);

        const providerPayload: ChannelDispatchPayload = {
          notificationId: dispatchId,
          userId,
          incidentId: dto.incidentId,
          title,
          content,
          severity,
          channel,
          ...(channel === NOTIFICATION_CHANNEL.EMAIL && user?.email
            ? { recipientEmail: user.email }
            : {}),
          ...(channel === NOTIFICATION_CHANNEL.ZALO_BOT && zaloBinding?.chatId
            ? { zaloChatId: zaloBinding.chatId }
            : {}),
          incidentAlert: {
            ...baseIncidentAlert,
            ...(channel === NOTIFICATION_CHANNEL.EMAIL
              ? {
                  evidenceAsset: preloadedEmailEvidenceAsset,
                  referenceEvidenceAsset: preloadedEmailReferenceAsset,
                }
              : channel === NOTIFICATION_CHANNEL.ZALO_BOT
                ? { evidenceAsset: preloadedZaloAsset }
                : {}),
          },
        };

        deferredDeliveries.push(() => {
          Promise.resolve(provider.dispatch(providerPayload))
            .then((res) => {
              const ok = res.status === "SENT";
              notificationsDispatchedTotal.inc({
                channel,
                status: ok ? "sent" : "failed",
              });
              return this.repository.updateIncidentNotificationStatus?.(
                dto.incidentId,
                userId,
                channel,
                ok ? NOTIFICATION_STATUS.SENT : NOTIFICATION_STATUS.FAILED,
              );
            })
            .catch(() => {
              notificationsDispatchedTotal.inc({ channel, status: "failed" });
              return this.repository.updateIncidentNotificationStatus?.(
                dto.incidentId,
                userId,
                channel,
                NOTIFICATION_STATUS.FAILED,
              );
            })
            .catch(() => undefined);
        });
      }
    }

    // 5b. Global WEBHOOK rules (userId: null) — khử trùng đúng 1 lần theo (incidentId, webhookUrl)
    const webhookProvider = this.resolveChannelProvider(
      NOTIFICATION_CHANNEL.WEBHOOK,
    );
    if (webhookProvider && routingEvaluation.globalWebhookDeliveries.length > 0) {
      for (const globalWh of routingEvaluation.globalWebhookDeliveries) {
        let decryptedSecret: string | undefined;
        if (globalWh.webhookSecretEncrypted) {
          try {
            decryptedSecret = decryptSecret(globalWh.webhookSecretEncrypted);
          } catch {
            decryptedSecret = undefined;
          }
        }
        const dispatchId = crypto.randomUUID();
        notificationsToCreate.push({
          userId: globalWh.persistUserId,
          incidentId: dto.incidentId,
          templateId: null,
          channel: NOTIFICATION_CHANNEL.WEBHOOK,
          title,
          content,
          severity,
          status: NOTIFICATION_STATUS.PENDING,
          sentAt: null,
        });
        dispatchedResult.push({
          id: dispatchId,
          userId: globalWh.persistUserId,
          channel: NOTIFICATION_CHANNEL.WEBHOOK,
          status: NOTIFICATION_STATUS.PENDING,
        });
        usedChannels.add(NOTIFICATION_CHANNEL.WEBHOOK);

        const globalWhPayload: ChannelDispatchPayload = {
          notificationId: dispatchId,
          userId: globalWh.persistUserId,
          incidentId: dto.incidentId,
          title,
          content,
          severity,
          channel: NOTIFICATION_CHANNEL.WEBHOOK,
          webhookConfig: {
            url: globalWh.webhookUrl,
            ...(decryptedSecret ? { secret: decryptedSecret } : {}),
          },
          metadata: {
            routingRuleId: globalWh.ruleId,
            routingRuleName: globalWh.ruleName,
            scope: "GLOBAL",
          },
          incidentAlert: baseIncidentAlert,
        };

        deferredDeliveries.push(() => {
          Promise.resolve(webhookProvider.dispatch(globalWhPayload))
            .then((res) =>
              this.repository.updateIncidentNotificationStatus?.(
                dto.incidentId,
                globalWh.persistUserId,
                NOTIFICATION_CHANNEL.WEBHOOK,
                res.status === "SENT"
                  ? NOTIFICATION_STATUS.SENT
                  : NOTIFICATION_STATUS.FAILED,
              ),
            )
            .catch(() =>
              this.repository.updateIncidentNotificationStatus?.(
                dto.incidentId,
                globalWh.persistUserId,
                NOTIFICATION_CHANNEL.WEBHOOK,
                NOTIFICATION_STATUS.FAILED,
              ),
            )
            .catch(() => undefined);
        });
      }
    }

    // 6. Lưu hàng loạt vào CSDL ppe_notification_db trước khi phát SSE và gửi bất đồng bộ
    if (notificationsToCreate.length > 0) {
      await this.repository.createManyNotifications(notificationsToCreate);
    }

    for (const emitSse of deferredSseDispatches) {
      emitSse();
    }

    for (const startDelivery of deferredDeliveries) {
      startDelivery();
    }

    return {
      incidentId: dto.incidentId,
      dispatchedCount: notificationsToCreate.length,
      channels: Array.from(usedChannels),
      notifications: dispatchedResult,
    };
  }

  private async loadUserPreferenceMap(recipientIds: string[]) {
    const allPreferences = this.repository.findPreferencesByUserIds
      ? await this.repository.findPreferencesByUserIds(recipientIds)
      : (
          await Promise.all(
            recipientIds.map(async (id) => {
              const prefs = await this.repository.findUserPreferences(id);
              return prefs.map((p) => ({ ...p, userId: (p as any).userId || id }));
            }),
          )
        ).flat();
    const userPrefMap = new Map<string, Map<string, (typeof allPreferences)[number]>>();
    for (const pref of allPreferences) {
      const uId =
        (pref as any).userId ||
        (recipientIds.length === 1 ? recipientIds[0] : undefined);
      if (uId) {
        if (!userPrefMap.has(uId)) {
          userPrefMap.set(uId, new Map());
        }
        userPrefMap.get(uId)!.set(pref.channel, pref);
      }
    }
    return userPrefMap;
  }

  /**
   * Phát thông báo IN_APP + SSE realtime khi có bình luận mới trên sự cố (/incidents/[id]).
   * Không gửi email để tránh spam khi trao đổi hiện trường; tôn trọng feature.notifications.enabled & NotificationPreference.
   */
  async dispatchIncidentCommentNotification(
    dto: DispatchIncidentCommentNotificationDto,
  ): Promise<DispatchIncidentCommentNotificationResultDto> {
    if (!(await this.isNotificationsEnabled())) {
      return {
        incidentId: dto.incidentId,
        commentId: dto.commentId,
        dispatchedCount: 0,
        recipientUserIds: [],
      };
    }

    const siteRecipients = await this.identityClient.getIncidentRecipients(
      dto.siteId,
    );

    const managementRoles = new Set<string>([
      ROLES.ADMIN,
      ROLES.SAFETY_MANAGER,
      ROLES.MANAGER,
    ]);
    const managementIds = siteRecipients
      .filter((u) => u.role && managementRoles.has(u.role.toUpperCase()))
      .map((u) => u.id);

    const recipientSet = new Set<string>([
      ...managementIds,
      ...(dto.assignedUserIds || []),
      ...(dto.participantUserIds || []),
    ]);
    recipientSet.delete(dto.authorId);

    const recipientIds = Array.from(recipientSet).filter((id) => isUuid(id));
    if (recipientIds.length === 0) {
      return {
        incidentId: dto.incidentId,
        commentId: dto.commentId,
        dispatchedCount: 0,
        recipientUserIds: [],
      };
    }

    const authorFromSite = siteRecipients.find((u) => u.id === dto.authorId);
    const resolvedAuthorName =
      dto.authorName?.trim() ||
      authorFromSite?.fullName?.trim() ||
      dto.authorEmail?.split("@")[0]?.trim() ||
      "Cán bộ an toàn";

    const normalizedComment = dto.comment.replace(/\s+/g, " ").trim();
    const snippet =
      normalizedComment.length > 180
        ? normalizedComment.slice(0, 177) + "..."
        : normalizedComment;

    const shortId = dto.incidentId.slice(0, 8);
    const rawTitle = dto.siteName
      ? `Bình luận mới tại sự cố #${shortId} (${dto.siteName})`
      : `Bình luận mới tại sự cố #${shortId}`;
    const title = rawTitle.length > 255 ? rawTitle.slice(0, 252) + "..." : rawTitle;
    const content = `[BÌNH LUẬN] ${resolvedAuthorName}: ${snippet}`;
    const severity = NOTIFICATION_SEVERITY.NORMAL;
    const severityWeight = SEVERITY_WEIGHT[severity] || 2;
    const createdAtIso = dto.createdAt
      ? new Date(dto.createdAt).toISOString()
      : new Date().toISOString();

    const userPrefMap = await this.loadUserPreferenceMap(recipientIds);
    const notificationsToCreate: Array<{
      userId: string;
      incidentId: string;
      templateId: null;
      channel: string;
      title: string;
      content: string;
      severity: string;
      status: string;
      sentAt: Date;
    }> = [];
    const deliveredUserIds: string[] = [];
    const deferredCommentSse: Array<{ userId: string; event: { type: string; data: Record<string, unknown> } }> = [];

    for (const userId of recipientIds) {
      const prefMap = userPrefMap.get(userId) || new Map();
      const inAppPref = prefMap.get(NOTIFICATION_CHANNEL.IN_APP);
      const inAppEnabled = inAppPref ? inAppPref.enabled : true;
      const inAppThreshold = (inAppPref?.severityThreshold ||
        NOTIFICATION_SEVERITY.LOW) as NotificationSeverity;
      const inAppThresholdWeight = SEVERITY_WEIGHT[inAppThreshold] || 1;

      if (!inAppEnabled || severityWeight < inAppThresholdWeight) {
        continue;
      }

      notificationsToCreate.push({
        userId,
        incidentId: dto.incidentId,
        templateId: null,
        channel: NOTIFICATION_CHANNEL.IN_APP,
        title,
        content,
        severity,
        status: NOTIFICATION_STATUS.SENT,
        sentAt: new Date(createdAtIso),
      });
      deliveredUserIds.push(userId);

      deferredCommentSse.push({
        userId,
        event: {
          type: "notification:incident_comment",
          data: {
            incidentId: dto.incidentId,
            commentId: dto.commentId,
            siteId: dto.siteId,
            cameraId: dto.cameraId,
            cameraCode: dto.cameraCode,
            siteName: dto.siteName,
            violationType: dto.violationType,
            authorId: dto.authorId,
            authorName: resolvedAuthorName,
            comment: snippet,
            title,
            content,
            severity,
            createdAt: createdAtIso,
          },
        },
      });
    }

    if (notificationsToCreate.length > 0) {
      await this.repository.createManyNotifications(notificationsToCreate);
      for (const sseItem of deferredCommentSse) {
        this.sse.sendToUser(sseItem.userId, sseItem.event);
      }
    }

    return {
      incidentId: dto.incidentId,
      commentId: dto.commentId,
      dispatchedCount: notificationsToCreate.length,
      recipientUserIds: deliveredUserIds,
    };
  }

  // ─────────────────────────────────────────────
  // User Notifications Inbox Management
  // ─────────────────────────────────────────────

  async list(
    userId: string,
    dto: ListNotificationsDto,
  ): Promise<ListNotificationsResponseDto> {
    const [items, total, meta] = await this.repository.findMany(userId, dto);

    return {
      items,
      total,
      page: meta.page,
      limit: meta.limit,
      totalPages: meta.totalPages,
      meta,
    };
  }

  async getUnreadCount(userId: string): Promise<UnreadCountResponseDto> {
    const unreadCount = await this.repository.countUnread(userId);
    return { unreadCount };
  }

  async markAsRead(userId: string, notificationId: string): Promise<void> {
    const notification = await this.repository.findOne(notificationId, userId);
    if (!notification) {
      throw new AppError("Không tìm thấy thông báo", 404, ERROR_CODE.NOT_FOUND);
    }
    await this.repository.markAsRead(notificationId, userId);
    this.sse.sendToUser(userId, {
      type: "notification:read",
      data: { notificationId },
    });
  }

  async markAllAsRead(userId: string): Promise<void> {
    await this.repository.markAllAsRead(userId);
    this.sse.sendToUser(userId, {
      type: "notification:read_all",
      data: {},
    });
  }

  async delete(userId: string, notificationId: string): Promise<void> {
    const notification = await this.repository.findOne(notificationId, userId);
    if (!notification) {
      throw new AppError("Không tìm thấy thông báo", 404, ERROR_CODE.NOT_FOUND);
    }
    await this.repository.delete(notificationId, userId);
  }

  async archive(userId: string, notificationId: string): Promise<void> {
    const notification = await this.repository.findOne(notificationId, userId);
    if (!notification) {
      throw new AppError("Không tìm thấy thông báo", 404, ERROR_CODE.NOT_FOUND);
    }
    await this.repository.archive(notificationId, userId);
  }

  async unarchive(userId: string, notificationId: string): Promise<void> {
    const notification = await this.repository.findOne(notificationId, userId);
    if (!notification) {
      throw new AppError("Không tìm thấy thông báo", 404, ERROR_CODE.NOT_FOUND);
    }
    await this.repository.unarchive(notificationId, userId);
  }

  async archiveAllRead(userId: string): Promise<{ archivedCount: number }> {
    const result = await this.repository.archiveAllRead(userId);
    return { archivedCount: result.count };
  }

  // ─────────────────────────────────────────────
  // User Notification Preferences Management
  // ─────────────────────────────────────────────

  // SEC-44: Tuân thủ chuẩn phương thức HTTP an toàn (Safe Methods RFC 7231).
  // GET /preferences chỉ đọc dữ liệu, tuyệt đối không được phép ghi (upsert) vào CSDL nếu người dùng chưa có cấu hình.
  // Trả về cấu hình đã lưu kết hợp với cấu hình mặc định (in-memory) cho các kênh còn thiếu mà không gây side-effect.
  async getUserPreferences(userId: string): Promise<NotificationPreferenceDto[]> {
    const supportedChannels = new Set<string>(
      DEFAULT_PREFERENCES.map((d) => d.channel),
    );
    const rawPreferences = await this.repository.findUserPreferences(userId);
    const preferences = rawPreferences.filter((p) =>
      supportedChannels.has(p.channel),
    );
    const existingChannels = new Set(preferences.map((p) => p.channel));
    const merged = [...preferences];

    for (const def of DEFAULT_PREFERENCES) {
      if (!existingChannels.has(def.channel)) {
        merged.push({
          id: `default-${userId}-${def.channel}`,
          userId,
          channel: def.channel,
          enabled: def.enabled,
          severityThreshold: def.severityThreshold,
          createdAt: new Date(0),
          updatedAt: new Date(0),
        });
      }
    }

    return merged;
  }

  async updateUserPreference(
    userId: string,
    dto: UpdateNotificationPreferenceDto,
  ): Promise<NotificationPreferenceDto> {
    if (!new Set<string>(SUPPORTED_PREFERENCE_CHANNELS).has(dto.channel)) {
      throw new AppError(
        "Kênh cấu hình thông báo cá nhân chỉ hỗ trợ IN_APP, EMAIL và ZALO_BOT",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (dto.channel === NOTIFICATION_CHANNEL.ZALO_BOT && dto.enabled) {
      const binding = await this.zaloBot.findBindingByUserId(userId);
      if (!binding) {
        throw new AppError(
          "Vui lòng liên kết tài khoản Zalo Bot trước khi bật nhận thông báo qua Zalo",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    return this.repository.upsertPreference(
      userId,
      dto.channel,
      dto.enabled,
      dto.severityThreshold || NOTIFICATION_SEVERITY.LOW,
    );
  }

  // ─────────────────────────────────────────────
  // Legacy / Direct Send & Broadcast
  // ─────────────────────────────────────────────

  async send(
    dto: SendNotificationDto,
    options?: { preRenderedEmailHtml?: string },
  ): Promise<{ sentCount: number }> {
    await this.assertNotificationsEnabled();

    const {
      userIds,
      channels,
      title: rawTitle,
      content,
      severity = NOTIFICATION_SEVERITY.NORMAL,
      incidentId,
    } = dto;

    const title = (rawTitle || "").length > 255 ? rawTitle.slice(0, 252) + "..." : rawTitle;

    // SEC-31: Xác thực actionUrl chống tấn công SSRF & DNS Rebinding
    if (dto.actionUrl) {
      await assertSafePublicUrl(dto.actionUrl);
    }

    // SEC-21: Deduplicate userIds & channels để chống Notification Bombing
    const uniqueUserIds = Array.from(new Set(userIds || []));
    const uniqueChannels = Array.from(
      new Set((channels || []).map((c) => String(c).trim().toUpperCase())),
    );

    // Phân giải toàn bộ channel providers thông qua ChannelProviderRegistry (hỗ trợ kênh mở rộng)
    const providersByChannel = new Map<string, INotificationChannelProvider>();
    for (const ch of uniqueChannels) {
      const provider = this.resolveChannelProvider(ch);
      if (!provider) {
        throw new AppError(
          `Kênh thông báo chưa được hỗ trợ hoặc chưa triển khai: ${ch}`,
          400,
          ERROR_CODE.BAD_REQUEST,
        );
      }
      providersByChannel.set(ch, provider);
    }

    const zaloBindingMap = new Map<string, UserZaloBindingRecord>();
    if (uniqueChannels.includes(NOTIFICATION_CHANNEL.ZALO_BOT)) {
      const bindings = await this.zaloBot.findBindingsByUserIds(uniqueUserIds);
      for (const b of bindings) {
        zaloBindingMap.set(b.userId, b);
      }
    }

    const emailMap = new Map<string, string>();
    if (uniqueChannels.includes(NOTIFICATION_CHANNEL.EMAIL) && dto.recipientEmails) {
      if (Array.isArray(dto.recipientEmails)) {
        dto.recipientEmails.forEach((email: string, idx: number) => {
          if (uniqueUserIds[idx]) emailMap.set(uniqueUserIds[idx], email);
        });
      } else {
        Object.entries(dto.recipientEmails).forEach(([uid, email]) => {
          if (typeof email === "string") emailMap.set(uid, email);
        });
      }
    }

    const safeSubject = title.replace(/[\r\n]+/g, " ").trim();
    const preRenderedEmailHtml =
      uniqueChannels.includes(NOTIFICATION_CHANNEL.EMAIL)
        ? (options?.preRenderedEmailHtml ??
          this.emailTemplateService.baseLayout(
            safeSubject,
            `<p>${escapeHtml(content).replace(/\r?\n/g, "<br/>")}</p>`,
          ))
        : undefined;

    const webhookUrlFromMeta =
      typeof dto.metadata?.webhookUrl === "string"
        ? dto.metadata.webhookUrl.trim()
        : "";
    const webhookSecretFromMeta =
      typeof dto.metadata?.webhookSecret === "string"
        ? dto.metadata.webhookSecret
        : "";

    const buildPayload = (
      userId: string,
      channel: string,
    ): ChannelDispatchPayload => ({
      userId,
      incidentId: incidentId || null,
      title,
      content,
      severity,
      channel,
      actionUrl: dto.actionUrl,
      metadata: dto.metadata,
      ...(channel === NOTIFICATION_CHANNEL.EMAIL
        ? {
            recipientEmail:
              emailMap.get(userId) || (dto as any).recipientEmail,
            renderedHtml: preRenderedEmailHtml,
          }
        : {}),
      ...(channel === NOTIFICATION_CHANNEL.ZALO_BOT
        ? { zaloChatId: zaloBindingMap.get(userId)?.chatId }
        : {}),
      ...(channel === NOTIFICATION_CHANNEL.WEBHOOK && webhookUrlFromMeta
        ? {
            webhookConfig: {
              url: webhookUrlFromMeta,
              ...(webhookSecretFromMeta
                ? { secret: webhookSecretFromMeta }
                : {}),
            },
          }
        : {}),
    });

    // Fail-fast recipient/endpoint validation per provider (SEC-27)
    for (const userId of uniqueUserIds) {
      for (const ch of uniqueChannels) {
        const provider = providersByChannel.get(ch)!;
        if (provider.validateRecipient) {
          await provider.validateRecipient(buildPayload(userId, ch));
        }
      }
    }

    const dispatchBatch = async <T>(
      items: T[],
      batchSize: number,
      handler: (item: T) => Promise<void>,
    ) => {
      for (let i = 0; i < items.length; i += batchSize) {
        const chunk = items.slice(i, i + batchSize);
        await Promise.allSettled(chunk.map((item) => handler(item)));
      }
    };

    const DISPATCH_CONCURRENCY = 10;
    const PERSIST_BATCH_SIZE = 500;
    const failedPairs = new Set<string>();
    const isSseChannel = (ch: string) =>
      ch === NOTIFICATION_CHANNEL.IN_APP || ch === NOTIFICATION_CHANNEL.WEB;

    if (uniqueUserIds.length > 0 && uniqueChannels.length > 0) {
      for (const ch of uniqueChannels) {
        if (isSseChannel(ch)) continue;
        const provider = providersByChannel.get(ch)!;
        await dispatchBatch(uniqueUserIds, DISPATCH_CONCURRENCY, async (userId) => {
          try {
            const res = await provider.dispatch(buildPayload(userId, ch));
            if (res.status !== "SENT") {
              failedPairs.add(`${userId}::${ch}`);
            }
          } catch {
            failedPairs.add(`${userId}::${ch}`);
          }
        });
      }
    }

    const dispatchedAt = new Date();
    const records: Array<{
      userId: string;
      incidentId: string | null;
      templateId: null;
      channel: string;
      title: string;
      content: string;
      severity: string;
      status: string;
      sentAt: Date | null;
    }> = [];

    for (const userId of uniqueUserIds) {
      for (const channel of uniqueChannels) {
        const isFailed = failedPairs.has(`${userId}::${channel}`);
        records.push({
          userId,
          incidentId: incidentId || null,
          templateId: null,
          channel,
          title,
          content,
          severity,
          status: isFailed ? NOTIFICATION_STATUS.FAILED : NOTIFICATION_STATUS.SENT,
          sentAt: isFailed ? null : dispatchedAt,
        });
      }
    }

    if (records.length > 0) {
      for (let i = 0; i < records.length; i += PERSIST_BATCH_SIZE) {
        await this.repository.createManyNotifications(
          records.slice(i, i + PERSIST_BATCH_SIZE),
        );
      }

      for (const ch of uniqueChannels) {
        if (!isSseChannel(ch)) continue;
        const provider = providersByChannel.get(ch)!;
        for (const userId of uniqueUserIds) {
          await provider.dispatch(buildPayload(userId, ch)).catch(() => {});
        }
      }
    }

    return {
      sentCount: records.filter((r) => r.status === NOTIFICATION_STATUS.SENT).length,
    };
  }

  async broadcast(
    dto: BroadcastNotificationDto,
  ): Promise<{ totalRecipients: number }> {
    await this.assertNotificationsEnabled();

    const safeTitle = (dto.title || "").length > 255 ? dto.title.slice(0, 252) + "..." : dto.title;

    // SEC-31: Xác thực actionUrl chống tấn công SSRF & DNS Rebinding
    if (dto.actionUrl) {
      await assertSafePublicUrl(dto.actionUrl);
    }

    // SEC-15 & Issue #2: Lưu trữ thông báo broadcast theo từng user để mỗi user tự chủ đọc/lưu trữ/xóa
    // mà không bị nhân đôi với bản ghi SYSTEM_BROADCAST_USER_ID. Chỉ fallback về SYSTEM_BROADCAST_USER_ID nếu chưa có user nào.
    // Hướng 1 (M2M): Ưu tiên danh sách toàn bộ active user IDs từ Identity Service; chỉ fallback về DB cục bộ khi M2M không khả dụng.
    const activeIdsFromIdentity = this.identityClient?.getActiveRecipientIds
      ? await this.identityClient.getActiveRecipientIds().catch(() => null)
      : null;

    let userIds: string[];
    if (Array.isArray(activeIdsFromIdentity)) {
      userIds = activeIdsFromIdentity;
    } else {
      const [dbUserIds, identityRecipients] = await Promise.all([
        this.repository.findDistinctUserIds(),
        this.identityClient?.getIncidentRecipients
          ? this.identityClient.getIncidentRecipients().catch(() => [])
          : Promise.resolve([]),
      ]);
      userIds = [...dbUserIds, ...identityRecipients.map((r) => r.id)];
    }
    const uniqueUserIds = Array.from(
      new Set(
        userIds.filter((id) => isUuid(id) && id !== SYSTEM_BROADCAST_USER_ID),
      ),
    );
    const recipientUserIds =
      uniqueUserIds.length > 0 ? uniqueUserIds : [SYSTEM_BROADCAST_USER_ID];

    const BROADCAST_CHUNK_SIZE = 500;
    const broadcastedAt = new Date();
    for (let i = 0; i < recipientUserIds.length; i += BROADCAST_CHUNK_SIZE) {
      const batch = recipientUserIds.slice(i, i + BROADCAST_CHUNK_SIZE);
      const records = batch.map((uid) => ({
        userId: uid,
        incidentId: null,
        templateId: null,
        channel: NOTIFICATION_CHANNEL.IN_APP,
        title: safeTitle,
        content: dto.content,
        severity: dto.severity || NOTIFICATION_SEVERITY.NORMAL,
        status: NOTIFICATION_STATUS.SENT,
        sentAt: broadcastedAt,
      }));
      await this.repository.createManyNotifications(records);
    }

    // Phát real-time SSE cho các client đang kết nối
    this.sse.broadcast({
      type: "notification:broadcast",
      data: {
        title: safeTitle,
        content: dto.content,
        severity: dto.severity || NOTIFICATION_SEVERITY.NORMAL,
        createdAt: new Date().toISOString(),
      },
    });

    return { totalRecipients: recipientUserIds.length };
  }

  // ─────────────────────────────────────────────
  // Template Management Service Methods
  // ─────────────────────────────────────────────

  async listTemplates(
    dto: ListNotificationTemplatesDto,
  ): Promise<ListNotificationTemplatesResponseDto> {
    const { data: items, meta } = await this.repository.findTemplates(dto);

    return {
      items: items.map((item) => ({
        id: item.id,
        code: item.code,
        name: item.name,
        channel: item.channel,
        subjectTemplate: item.subjectTemplate,
        contentTemplate: item.contentTemplate,
        status: item.status,
        createdAt: item.createdAt,
        updatedAt: item.updatedAt,
      })),
      total: meta.total,
      page: meta.page,
      limit: meta.limit,
      totalPages: meta.totalPages,
      meta,
    };
  }

  async getTemplateByCode(code: string) {
    const template = await this.repository.findTemplateByCode(code);
    if (!template) {
      throw new AppError(
        `Không tìm thấy mẫu thông báo với mã '${code}'`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    return template;
  }

  async createTemplate(
    data: CreateNotificationTemplateDto,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    const existing = await this.repository.findTemplateByCode(data.code);
    if (existing) {
      throw new AppError(
        `Mẫu thông báo với mã '${data.code}' đã tồn tại`,
        409,
        ERROR_CODE.DUPLICATE_ENTRY,
      );
    }

    const sanitizedData: CreateNotificationTemplateDto = {
      ...data,
      ...(data.contentTemplate !== undefined
        ? { contentTemplate: sanitizeBasicHtml(data.contentTemplate) }
        : {}),
      ...(data.content !== undefined
        ? { content: sanitizeBasicHtml(data.content) }
        : {}),
    };
    const template = await this.repository.createTemplate(sanitizedData);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.CREATE_NOTIFICATION_TEMPLATE,
      targetType: AUDIT_TARGET_TYPE.NOTIFICATION_TEMPLATE,
      targetId: template.id,
      details: { code: template.code, name: template.name },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return template;
  }

  async updateTemplate(
    id: string,
    data: UpdateNotificationTemplateDto,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    const template = await this.repository.findTemplateById(id);
    if (!template) {
      throw new AppError("Không tìm thấy mẫu thông báo", 404, ERROR_CODE.NOT_FOUND);
    }

    const sanitizedData: UpdateNotificationTemplateDto = {
      ...data,
      ...(data.contentTemplate !== undefined
        ? { contentTemplate: sanitizeBasicHtml(data.contentTemplate) }
        : {}),
      ...(data.content !== undefined
        ? { content: sanitizeBasicHtml(data.content) }
        : {}),
    };
    const updated = await this.repository.updateTemplate(id, sanitizedData);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.UPDATE_NOTIFICATION_TEMPLATE,
      targetType: AUDIT_TARGET_TYPE.NOTIFICATION_TEMPLATE,
      targetId: template.id,
      details: { code: template.code, updatedFields: Object.keys(data) },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return updated;
  }

  async deleteTemplate(
    id: string,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ): Promise<void> {
    const template = await this.repository.findTemplateById(id);
    if (!template) {
      throw new AppError("Không tìm thấy mẫu thông báo", 404, ERROR_CODE.NOT_FOUND);
    }

    const systemCodes = new Set<string>(Object.values(NOTIFICATION_TEMPLATE_CODE));
    if (systemCodes.has(template.code)) {
      throw new AppError(
        `Không thể xóa mẫu thông báo mặc định của hệ thống ('${template.code}')`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    await this.repository.deleteTemplate(id);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.DELETE_NOTIFICATION_TEMPLATE,
      targetType: AUDIT_TARGET_TYPE.NOTIFICATION_TEMPLATE,
      targetId: template.id,
      details: { code: template.code, name: template.name },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });
  }

  async previewTemplate(
    code: string,
    dto: PreviewNotificationTemplateDto,
  ): Promise<PreviewNotificationTemplateResponseDto> {
    const template = await this.getTemplateByCode(code);

    const subject = template.subjectTemplate
      ? renderTemplateString(template.subjectTemplate, dto.variables, {
          escapeHtml: false,
        })
          .replace(/[\r\n]+/g, " ")
          .trim()
      : null;
    const content = sanitizeBasicHtml(
      renderTemplateString(template.contentTemplate, dto.variables),
    );

    let html: string | undefined;
    if (template.channel === NOTIFICATION_CHANNEL.EMAIL) {
      html = sanitizeBasicHtml(
        this.emailTemplateService.baseLayout(
          (subject || template.name).replace(/[\r\n]+/g, " ").trim(),
          content,
        ),
      );
    }

    return {
      code: template.code,
      subject,
      title: subject,
      content,
      html,
    };
  }

  async testSendTemplate(
    code: string,
    userId: string,
    dto: TestSendNotificationTemplateDto,
    fallbackEmail?: string | null,
  ): Promise<{ message: string }> {
    await this.assertNotificationsEnabled();

    const template = await this.getTemplateByCode(code);
    const content = sanitizeBasicHtml(
      renderTemplateString(template.contentTemplate, dto.variables),
    );
    const subject = (
      template.subjectTemplate
        ? renderTemplateString(template.subjectTemplate, dto.variables, {
            escapeHtml: false,
          })
        : template.name
    )
      .replace(/[\r\n]+/g, " ")
      .trim();
    const targetEmail = dto.toEmail || fallbackEmail || undefined;
    const preRenderedEmailHtml = sanitizeBasicHtml(
      this.emailTemplateService.baseLayout(subject, content),
    );

    await this.send(
      {
        userIds: [userId],
        channels: dto.channels || [template.channel as NotificationChannel],
        title: subject,
        content,
        ...(targetEmail ? { recipientEmails: { [userId]: targetEmail } } : {}),
      },
      { preRenderedEmailHtml },
    );

    return {
      message: `Đã gửi thử thông báo thành công cho mẫu '${code}'`,
    };
  }

  // ─────────────────────────────────────────────
  // Email Worker Legacy Support
  // ─────────────────────────────────────────────

  async listEmails(dto: ListEmailsDto): Promise<ListEmailsResponseDto> {
    const { data: rawItems, meta } = await this.repository.findEmails(dto);
    const sensitiveKeys = new Set([
      "token",
      "verifytoken",
      "resettoken",
      "deactivationtoken",
      "otp",
      "code",
      "password",
      "temppassword",
      "secret",
      "refreshtoken",
      "backupcodes",
    ]);
    const items = rawItems.map((item) => {
      if (!item.templateData || typeof item.templateData !== "object" || Array.isArray(item.templateData)) {
        return item;
      }
      const redactedData = Object.fromEntries(
        Object.entries(item.templateData as Record<string, unknown>).map(([k, v]) => [
          k,
          sensitiveKeys.has(k.toLowerCase()) ? "[REDACTED]" : v,
        ]),
      );
      return { ...item, templateData: redactedData };
    });

    return {
      items,
      total: meta.total,
      page: meta.page,
      limit: meta.limit,
      totalPages: meta.totalPages,
      meta,
    };
  }

  async retryEmail(emailId: string): Promise<void> {
    const email = await this.repository.findEmailById(emailId);
    if (!email) {
      throw new AppError("Không tìm thấy bản ghi email", 404, ERROR_CODE.NOT_FOUND);
    }

    if (email.status !== EMAIL_STATUS.FAILED) {
      throw new AppError(
        "Chỉ có thể thử lại các email ở trạng thái FAILED (thất bại)",
        400,
        ERROR_CODE.INVALID_STATUS_TRANSITION,
      );
    }

    const resetSuccess = await this.repository.resetEmailForRetry(emailId);
    if (!resetSuccess) {
      throw new AppError(
        "Không thể thử lại email do trạng thái bản ghi đã thay đổi hoặc không phải FAILED",
        400,
        ERROR_CODE.INVALID_STATUS_TRANSITION,
      );
    }
  }

  // ─────────────────────────────────────────────
  // Alert Routing Rules CRUD (Phase 4 / R2)
  // ─────────────────────────────────────────────

  private isActorAdmin(actor: { role?: string }): boolean {
    return actor.role === ROLES.ADMIN || actor.role === "ADMIN";
  }

  private getActorAllowedSiteIds(actor: {
    siteId?: string | null;
    siteIds?: string[];
  }): Set<string> {
    return new Set<string>([
      ...(actor.siteId ? [actor.siteId] : []),
      ...(Array.isArray(actor.siteIds) ? actor.siteIds : []),
    ]);
  }

  private toRoutingRuleDto(
    record: AlertRoutingRuleEntity,
  ): AlertRoutingRuleItemDto {
    const channels = Array.isArray(record.channels)
      ? record.channels.filter((c): c is string => typeof c === "string")
      : [];
    const schedules = Array.isArray(record.schedules)
      ? (record.schedules as RuleScheduleItem[])
      : [];

    return {
      id: record.id,
      name: record.name,
      description: record.description ?? null,
      userId: record.userId ?? null,
      siteId: record.siteId ?? null,
      zoneId: record.zoneId ?? null,
      ruleCategory: record.ruleCategory ?? null,
      violationCode: record.violationCode ?? null,
      minSeverity: record.minSeverity || NOTIFICATION_SEVERITY.LOW,
      channels,
      schedules,
      webhookUrl: record.webhookUrl ?? null,
      hasWebhookSecret: Boolean(record.webhookSecretEncrypted),
      isActive: Boolean(record.isActive),
      priority: Number(record.priority ?? 0),
      createdBy: record.createdBy ?? null,
      createdAt: record.createdAt ?? new Date(),
      updatedAt: record.updatedAt ?? new Date(),
    };
  }

  async listRoutingRules(
    dto: ListAlertRoutingRulesDto,
    actor: { id: string; role?: string; siteId?: string | null; siteIds?: string[] },
  ): Promise<ListAlertRoutingRulesResponseDto> {
    const admin = this.isActorAdmin(actor);
    const allowedSites = this.getActorAllowedSiteIds(actor);

    if (!admin) {
      if (dto.userId !== undefined && dto.userId !== actor.id) {
        throw new AppError(
          "Bạn chỉ có quyền xem quy tắc định tuyến của chính mình",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
      if (dto.siteId && !allowedSites.has(dto.siteId)) {
        throw new AppError(
          "Bạn không có quyền truy cập quy tắc thuộc công trường này",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const { items, total, meta } = await this.repository.findRoutingRules(
      dto,
      admin
        ? undefined
        : {
            enforcedUserId: actor.id,
            allowedSiteIds: Array.from(allowedSites),
          },
    );

    return {
      items: items.map((item) => this.toRoutingRuleDto(item)),
      total,
      page: meta.page,
      limit: meta.limit,
      totalPages: meta.totalPages,
      meta,
    };
  }

  async createRoutingRule(
    dto: CreateAlertRoutingRuleDto,
    actor: { id: string; role?: string; siteId?: string | null; siteIds?: string[] },
    context?: { ipAddress?: string; userAgent?: string },
  ): Promise<AlertRoutingRuleItemDto> {
    const admin = this.isActorAdmin(actor);
    const allowedSites = this.getActorAllowedSiteIds(actor);

    if (!admin) {
      if (
        dto.userId === null ||
        (dto.userId !== undefined && dto.userId !== actor.id)
      ) {
        throw new AppError(
          "Chỉ Quản trị viên mới được phép tạo quy tắc toàn cục hoặc cho người dùng khác",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
      if (dto.siteId && !allowedSites.has(dto.siteId)) {
        throw new AppError(
          "Bạn không có quyền tạo quy tắc định tuyến cho công trường này",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const effectiveUserId = admin
      ? dto.userId === undefined
        ? null
        : dto.userId
      : actor.id;

    const channels = Array.from(
      new Set((dto.channels || []).map((c) => String(c).trim().toUpperCase())),
    );
    for (const ch of channels) {
      if (!this.resolveChannelProvider(ch)) {
        throw new AppError(
          `Kênh thông báo chưa được hỗ trợ hoặc chưa đăng ký: ${ch}`,
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    const cleanWebhookUrl = dto.webhookUrl ? dto.webhookUrl.trim() : null;
    if (cleanWebhookUrl) {
      await assertSafePublicUrl(cleanWebhookUrl, {
        allowPrivate: envConfig.webhook.allowPrivate,
      });
    }

    if (
      channels.includes(NOTIFICATION_CHANNEL.WEBHOOK) &&
      !cleanWebhookUrl &&
      !envConfig.webhook.defaultUrl
    ) {
      throw new AppError(
        "webhookUrl là bắt buộc khi kênh định tuyến bao gồm WEBHOOK",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const webhookSecretEncrypted = dto.webhookSecret
      ? encryptSecret(dto.webhookSecret)
      : null;

    const created = await this.repository.createRoutingRule({
      name: dto.name,
      description: dto.description ?? null,
      userId: effectiveUserId,
      siteId: dto.siteId ?? null,
      zoneId: dto.zoneId ?? null,
      ruleCategory: dto.ruleCategory ?? null,
      violationCode: dto.violationCode ?? null,
      minSeverity: dto.minSeverity || NOTIFICATION_SEVERITY.LOW,
      channels,
      schedules: dto.schedules ?? [],
      webhookUrl: cleanWebhookUrl,
      webhookSecretEncrypted,
      isActive: dto.isActive ?? true,
      priority: dto.priority ?? 0,
      createdBy: actor.id,
    });

    await this.repository.createAuditLog({
      actorId: actor.id,
      action: AUDIT_ACTION.CREATE_ALERT_ROUTING_RULE,
      targetType: AUDIT_TARGET_TYPE.ALERT_ROUTING_RULE,
      targetId: created.id,
      details: {
        name: created.name,
        userId: created.userId,
        siteId: created.siteId,
        zoneId: created.zoneId,
        ruleCategory: created.ruleCategory,
        violationCode: created.violationCode,
        channels,
      },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return this.toRoutingRuleDto(created);
  }

  async updateRoutingRule(
    id: string,
    dto: UpdateAlertRoutingRuleDto,
    actor: { id: string; role?: string; siteId?: string | null; siteIds?: string[] },
    context?: { ipAddress?: string; userAgent?: string },
  ): Promise<AlertRoutingRuleItemDto> {
    const existing = await this.repository.findRoutingRuleById(id);
    if (!existing) {
      throw new AppError(
        "Không tìm thấy quy tắc định tuyến cảnh báo",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    const admin = this.isActorAdmin(actor);
    const allowedSites = this.getActorAllowedSiteIds(actor);

    if (!admin) {
      if (existing.userId !== actor.id) {
        throw new AppError(
          "Bạn không có quyền chỉnh sửa quy tắc định tuyến này",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
      if (
        dto.userId === null ||
        (dto.userId !== undefined && dto.userId !== actor.id)
      ) {
        throw new AppError(
          "Chỉ Quản trị viên mới được phép thay đổi phạm vi người dùng của quy tắc",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
      if (dto.siteId && !allowedSites.has(dto.siteId)) {
        throw new AppError(
          "Bạn không có quyền gán quy tắc định tuyến cho công trường này",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    let nextChannels: string[] | undefined;
    if (dto.channels !== undefined) {
      nextChannels = Array.from(
        new Set(dto.channels.map((c) => String(c).trim().toUpperCase())),
      );
      for (const ch of nextChannels) {
        if (!this.resolveChannelProvider(ch)) {
          throw new AppError(
            `Kênh thông báo chưa được hỗ trợ hoặc chưa đăng ký: ${ch}`,
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
      }
    }

    let nextWebhookUrl: string | null | undefined;
    if (dto.webhookUrl !== undefined) {
      nextWebhookUrl = dto.webhookUrl ? dto.webhookUrl.trim() : null;
      if (nextWebhookUrl) {
        await assertSafePublicUrl(nextWebhookUrl, {
          allowPrivate: envConfig.webhook.allowPrivate,
        });
      }
    }

    const effectiveChannels =
      nextChannels ??
      (Array.isArray(existing.channels)
        ? existing.channels.filter((c): c is string => typeof c === "string")
        : []);
    const effectiveWebhookUrl =
      nextWebhookUrl !== undefined ? nextWebhookUrl : existing.webhookUrl;

    if (
      effectiveChannels.includes(NOTIFICATION_CHANNEL.WEBHOOK) &&
      !effectiveWebhookUrl &&
      !envConfig.webhook.defaultUrl
    ) {
      throw new AppError(
        "webhookUrl là bắt buộc khi kênh định tuyến bao gồm WEBHOOK",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    let nextSecretEncrypted: string | null | undefined;
    if (dto.webhookSecret === null) {
      nextSecretEncrypted = null;
    } else if (typeof dto.webhookSecret === "string" && dto.webhookSecret.length > 0) {
      nextSecretEncrypted = encryptSecret(dto.webhookSecret);
    }

    const updated = await this.repository.updateRoutingRule(id, {
      ...(dto.name !== undefined ? { name: dto.name } : {}),
      ...(dto.description !== undefined ? { description: dto.description } : {}),
      ...(dto.userId !== undefined ? { userId: dto.userId } : {}),
      ...(dto.siteId !== undefined ? { siteId: dto.siteId } : {}),
      ...(dto.zoneId !== undefined ? { zoneId: dto.zoneId } : {}),
      ...(dto.ruleCategory !== undefined ? { ruleCategory: dto.ruleCategory } : {}),
      ...(dto.violationCode !== undefined ? { violationCode: dto.violationCode } : {}),
      ...(dto.minSeverity !== undefined ? { minSeverity: dto.minSeverity } : {}),
      ...(nextChannels !== undefined ? { channels: nextChannels } : {}),
      ...(dto.schedules !== undefined ? { schedules: dto.schedules } : {}),
      ...(nextWebhookUrl !== undefined ? { webhookUrl: nextWebhookUrl } : {}),
      ...(nextSecretEncrypted !== undefined
        ? { webhookSecretEncrypted: nextSecretEncrypted }
        : {}),
      ...(dto.isActive !== undefined ? { isActive: dto.isActive } : {}),
      ...(dto.priority !== undefined ? { priority: dto.priority } : {}),
    });

    await this.repository.createAuditLog({
      actorId: actor.id,
      action: AUDIT_ACTION.UPDATE_ALERT_ROUTING_RULE,
      targetType: AUDIT_TARGET_TYPE.ALERT_ROUTING_RULE,
      targetId: updated.id,
      details: { updatedFields: Object.keys(dto) },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return this.toRoutingRuleDto(updated);
  }

  async deleteRoutingRule(
    id: string,
    actor: { id: string; role?: string },
    context?: { ipAddress?: string; userAgent?: string },
  ): Promise<void> {
    const existing = await this.repository.findRoutingRuleById(id);
    if (!existing) {
      throw new AppError(
        "Không tìm thấy quy tắc định tuyến cảnh báo",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    if (!this.isActorAdmin(actor) && existing.userId !== actor.id) {
      throw new AppError(
        "Bạn không có quyền xóa quy tắc định tuyến này",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    await this.repository.deleteRoutingRule(id);

    await this.repository.createAuditLog({
      actorId: actor.id,
      action: AUDIT_ACTION.DELETE_ALERT_ROUTING_RULE,
      targetType: AUDIT_TARGET_TYPE.ALERT_ROUTING_RULE,
      targetId: id,
      details: { name: existing.name },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });
  }
}

export const notificationService = new NotificationService(
  undefined,
  undefined,
  undefined,
  undefined,
  undefined,
  undefined,
  undefined,
  undefined,
  undefined,
  { providerRegistry: channelProviderRegistry },
);
