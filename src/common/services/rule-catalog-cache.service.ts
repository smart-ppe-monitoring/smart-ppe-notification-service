import IORedis from "ioredis";
import { envConfig } from "../../config/env.config";
import { GATEWAY_HEADERS } from "../constants/gateway.constant";
import {
  DEFAULT_SEED_RULE_CATALOG,
  RULE_CATALOG_REDIS_CHANNELS,
  RULE_CATEGORY,
  RuleCategory,
  SafetyRuleCatalogItem,
  normalizeRuleCode,
} from "../constants/rule-catalog.constant";
import { formatVietnamDateTime } from "../helpers/date.helper";
import { isAutomatedTestRuntime } from "../helpers/runtime.helper";
import { EVENT_NAMES } from "../constants/event.constant";
import type { EventBusService } from "./event-bus.service";

const CATALOG_CACHE_TTL_MS = 60_000;

export function inferFallbackRuleCategory(code: string): RuleCategory {
  const normalized = normalizeRuleCode(code);
  if (
    normalized === "RESTRICTED_AREA" ||
    normalized === "PEOPLE_COUNT_LIMIT" ||
    normalized === "CROWD_OVERLOAD" ||
    normalized.startsWith("ZONE_")
  ) {
    return RULE_CATEGORY.ZONE;
  }
  if (
    normalized === "FIRE_SMOKE" ||
    normalized === "FIRE" ||
    normalized === "SMOKE" ||
    normalized === "SPILL" ||
    normalized.startsWith("HAZARD_")
  ) {
    return RULE_CATEGORY.HAZARD;
  }
  if (
    normalized === "FALL_DETECTED" ||
    normalized === "RUNNING" ||
    normalized === "FIGHTING" ||
    normalized.startsWith("POSE_")
  ) {
    return RULE_CATEGORY.BEHAVIOR;
  }
  return RULE_CATEGORY.PPE;
}

/**
 * Nội suy chuỗi template `{key}` dạng plain-text cho cảnh báo động từ SafetyRuleCatalog.
 * Lưu ý: KHÔNG HTML-escape ở đây để giữ nguyên vẹn text cho IN_APP / ZALO_BOT / WEBHOOK;
 * lớp HTML Email (`MailService`) sẽ tự động escapeHtml() khi render vào HTML.
 */
export function interpolateAlertTemplate(
  template: string,
  variables: Record<string, string | undefined | null>,
): string {
  if (!template || typeof template !== "string") return "";
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, key) => {
    if (!Object.prototype.hasOwnProperty.call(variables, key)) {
      return match;
    }
    const val = variables[key];
    return val === undefined || val === null ? "" : String(val);
  });
}

export interface DynamicIncidentAlertInput {
  violationType: string;
  ruleCategory?: string;
  incidentRuleCategory?: string;
  severity?: string;
  cameraId?: string;
  cameraCode?: string;
  zoneName?: string;
  siteName?: string;
  detectedAt?: Date | string;
  description?: string;
}

export interface FormattedDynamicIncidentAlert {
  title: string;
  content: string;
  renderedTemplate: string;
  displayName: string;
  displayNameEn: string;
  ruleCategory: RuleCategory;
  violationCode: string;
  cameraLabel: string;
  zoneName: string;
  siteName: string;
  severity: string;
  detectedAtFormatted: string;
}

export class RuleCatalogCacheService {
  private cachedItems: {
    items: SafetyRuleCatalogItem[];
    expiresAt: number;
  } | null = null;
  private redisSubscriber?: IORedis;
  private readonly customFetcher?: () => Promise<
    SafetyRuleCatalogItem[] | null
  >;
  private eventBusSubscribed = false;

  constructor(
    customFetcher?: () => Promise<SafetyRuleCatalogItem[] | null>,
    options?: { enablePubSub?: boolean },
  ) {
    this.customFetcher = customFetcher;
    const enablePubSub =
      options?.enablePubSub ??
      (!isAutomatedTestRuntime() && envConfig.redis.enabled && !customFetcher);
    if (enablePubSub) {
      this.initRedisPubSub();
    }
  }

  private initRedisPubSub(): void {
    try {
      this.redisSubscriber = new IORedis({
        host: envConfig.redis.host,
        port: envConfig.redis.port,
        password: envConfig.redis.password,
        maxRetriesPerRequest: null,
        enableReadyCheck: false,
        lazyConnect: true,
        retryStrategy: (times: number) => Math.min(times * 500, 30_000),
      });

      this.redisSubscriber.on("ready", () => {
        this.redisSubscriber?.subscribe(
          RULE_CATALOG_REDIS_CHANNELS.CATALOG_UPDATED,
          (err) => {
            if (err) {
              console.warn(
                "[RuleCatalogCache] Redis subscribe error:",
                err.message,
              );
            }
          },
        );
      });

      this.redisSubscriber.on("message", (channel, message) => {
        this.handlePubSubMessage(channel, message);
      });

      this.redisSubscriber.on("error", () => {
        // Fallback an toàn về TTL / seed catalog nếu Redis không khả dụng
      });

      this.redisSubscriber.connect().catch(() => {});
    } catch {
      // Ignore init error when Redis is offline
    }
  }

  registerEventBus(bus: Pick<EventBusService, "subscribe">): void {
    if (this.eventBusSubscribed) return;
    this.eventBusSubscribed = true;
    bus.subscribe(EVENT_NAMES.PPE_CATALOG_UPDATED, async () => {
      this.invalidate();
    });
  }

  handlePubSubMessage(channel: string, _message?: string): void {
    if (channel !== RULE_CATALOG_REDIS_CHANNELS.CATALOG_UPDATED) return;
    this.invalidate();
  }

  invalidate(): void {
    this.cachedItems = null;
  }

  private async fetchRemoteCatalog(): Promise<SafetyRuleCatalogItem[] | null> {
    if (this.customFetcher) {
      return this.customFetcher();
    }

    const baseUrl = envConfig.site.serviceUrl;
    if (!baseUrl) {
      return null;
    }

    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (envConfig.gateway.internalSecret) {
      headers[GATEWAY_HEADERS.INTERNAL_SECRET] =
        envConfig.gateway.internalSecret;
    }
    if (envConfig.internalService.token) {
      headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN] =
        envConfig.internalService.token;
    }

    const res = await fetch(
      `${baseUrl.replace(/\/+$/, "")}/api/v1/safety-rules/internal/catalog?includeArchived=true`,
      {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(3000),
      },
    );

    if (!res.ok) {
      return null;
    }

    const body = (await res.json()) as { data?: unknown };
    const rawItems = Array.isArray(body?.data)
      ? body.data
      : Array.isArray(body)
        ? body
        : null;
    if (!rawItems) {
      return null;
    }

    return rawItems.filter(
      (item): item is SafetyRuleCatalogItem =>
        Boolean(item) &&
        typeof (item as SafetyRuleCatalogItem).code === "string",
    );
  }

  async getAll(forceRefresh = false): Promise<SafetyRuleCatalogItem[]> {
    if (
      !forceRefresh &&
      this.cachedItems &&
      Date.now() < this.cachedItems.expiresAt
    ) {
      return this.cachedItems.items;
    }

    if (isAutomatedTestRuntime() && !this.customFetcher) {
      return [...DEFAULT_SEED_RULE_CATALOG];
    }

    try {
      const remote = await this.fetchRemoteCatalog();
      if (remote && remote.length > 0) {
        this.cachedItems = {
          items: remote,
          expiresAt: Date.now() + CATALOG_CACHE_TTL_MS,
        };
        return remote;
      }
    } catch {
      // Fallback sang cache cũ hoặc DEFAULT_SEED_RULE_CATALOG
    }

    if (this.cachedItems) {
      return this.cachedItems.items;
    }

    const fallback = [...DEFAULT_SEED_RULE_CATALOG];
    this.cachedItems = {
      items: fallback,
      expiresAt: Date.now() + 15_000,
    };
    return fallback;
  }

  async getByCode(
    rawCode: string,
  ): Promise<SafetyRuleCatalogItem | undefined> {
    if (!rawCode || typeof rawCode !== "string") return undefined;
    const rawUpper = rawCode.trim().toUpperCase();
    const normalized = normalizeRuleCode(rawUpper);
    const items = await this.getAll();
    return (
      items.find((i) => i.code.trim().toUpperCase() === normalized) ||
      items.find((i) => i.code.trim().toUpperCase() === rawUpper)
    );
  }

  async formatDynamicIncidentAlert(
    input: DynamicIncidentAlertInput,
  ): Promise<FormattedDynamicIncidentAlert> {
    const rawUpper = (input.violationType || "UNKNOWN").trim().toUpperCase();
    const violationCode = normalizeRuleCode(rawUpper);
    const catalogItem = await this.getByCode(violationCode);

    const candidateCategory = (
      input.ruleCategory ||
      input.incidentRuleCategory ||
      catalogItem?.category ||
      inferFallbackRuleCategory(violationCode)
    )
      .trim()
      .toUpperCase() as RuleCategory;

    const ruleCategory: RuleCategory = (
      Object.values(RULE_CATEGORY) as string[]
    ).includes(candidateCategory)
      ? candidateCategory
      : inferFallbackRuleCategory(violationCode);

    const displayName = catalogItem?.displayNameVi || input.violationType;
    const displayNameEn = catalogItem?.displayNameEn || input.violationType;
    const severity = (input.severity || "NORMAL").trim().toUpperCase();
    const cameraLabel = input.cameraCode || input.cameraId || "Chưa xác định";
    const zoneName = input.zoneName?.trim() || "Khu vực giám sát";
    const siteName = input.siteName?.trim() || "Công trường";

    const detectedAtDate =
      input.detectedAt instanceof Date
        ? input.detectedAt
        : new Date(input.detectedAt || Date.now());
    const detectedAtFormatted = Number.isNaN(detectedAtDate.getTime())
      ? formatVietnamDateTime(new Date())
      : formatVietnamDateTime(detectedAtDate);

    const template =
      catalogItem?.alertTemplateVi ||
      "Phát hiện {displayName} tại camera {cameraName} ({zoneName})";

    const renderedTemplate = interpolateAlertTemplate(template, {
      displayName,
      displayNameEn,
      violationType: violationCode,
      code: violationCode,
      category: ruleCategory,
      ruleCategory,
      cameraName: cameraLabel,
      cameraCode: cameraLabel,
      zoneName,
      siteName,
      severity,
      detectedAt: detectedAtFormatted,
    }).trim();

    let content = renderedTemplate;
    // Bảo toàn bất biến nhận diện camera trong nội dung cảnh báo
    if (
      (input.cameraCode || input.cameraId) &&
      !content.includes(cameraLabel)
    ) {
      content = `${content} tại vị trí camera ${cameraLabel}`;
    }

    const cleanDescription = input.description
      ?.trim()
      .replace(/[.\s]+$/, "");
    if (cleanDescription && !content.includes(cleanDescription)) {
      content = `${content}. ${cleanDescription}`;
    }

    if (!content.endsWith(".")) {
      content = `${content}.`;
    }

    const rawTitle = `🚨 Cảnh báo ${ruleCategory} [${severity}]: ${displayName} tại ${siteName}`;
    const title =
      rawTitle.length > 255 ? rawTitle.slice(0, 252) + "..." : rawTitle;

    return {
      title,
      content,
      renderedTemplate,
      displayName,
      displayNameEn,
      ruleCategory,
      violationCode,
      cameraLabel,
      zoneName,
      siteName,
      severity,
      detectedAtFormatted,
    };
  }

  async close(): Promise<void> {
    this.cachedItems = null;
    if (this.redisSubscriber) {
      this.redisSubscriber.disconnect();
      this.redisSubscriber = undefined;
    }
  }
}

export const ruleCatalogCacheService = new RuleCatalogCacheService();
