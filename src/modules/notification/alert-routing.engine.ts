import {
  DEFAULT_ALERT_TIMEZONE,
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  SEVERITY_WEIGHT,
  SYSTEM_BROADCAST_USER_ID,
} from "../../common/constants/notification.constant";
import {
  RuleScheduleItem,
  normalizeRuleCode,
} from "../../common/constants/rule-catalog.constant";
import { isUuid } from "../../common/helpers/uuid.helper";

export interface AlertRoutingRuleEntity {
  id: string;
  name: string;
  description?: string | null;
  userId: string | null;
  siteId: string | null;
  zoneId: string | null;
  ruleCategory: string | null;
  violationCode: string | null;
  minSeverity: string;
  channels: unknown;
  schedules: unknown;
  webhookUrl: string | null;
  webhookSecretEncrypted?: string | null;
  isActive: boolean;
  priority: number;
  createdBy?: string | null;
  createdAt?: Date;
  updatedAt?: Date;
}

export interface UserChannelPreferenceRecord {
  channel: string;
  enabled: boolean;
  severityThreshold: string;
}

export interface AlertRoutingContext {
  incidentId: string;
  siteId?: string;
  zoneId?: string;
  ruleCategory?: string;
  violationCode: string;
  severity: string;
  detectedAt: Date;
}

export interface GlobalWebhookDeliveryPlan {
  ruleId: string;
  ruleName: string;
  webhookUrl: string;
  webhookSecretEncrypted?: string | null;
  persistUserId: string;
}

export interface RecipientRoutingPlan {
  userId: string;
  channels: string[];
  matchedRuleIds: string[];
  usedFallbackPreferences: boolean;
  userWebhookConfigs: Array<{
    ruleId: string;
    url: string;
    secretEncrypted?: string | null;
  }>;
}

export interface AlertRoutingEvaluationResult {
  matchedRuleIds: string[];
  globalWebhookDeliveries: GlobalWebhookDeliveryPlan[];
  recipientPlans: Map<string, RecipientRoutingPlan>;
}

export function isValidIanaTimezone(timezone: string): boolean {
  if (!timezone || typeof timezone !== "string" || !timezone.trim()) {
    return false;
  }
  try {
    new Intl.DateTimeFormat(undefined, { timeZone: timezone.trim() });
    return true;
  } catch {
    return false;
  }
}

export function parseHhmmToMinutes(
  raw: string,
  allow2400 = false,
): number | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const match = /^(\d{2}):(\d{2})$/.exec(trimmed);
  if (!match) return null;
  const hh = Number(match[1]);
  const mm = Number(match[2]);
  if (hh === 24 && mm === 0) {
    return allow2400 ? 24 * 60 : null;
  }
  if (hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59) {
    return hh * 60 + mm;
  }
  return null;
}

function getLocalClockParts(
  date: Date,
  timezone: string,
): { nowMinutes: number; dayOfWeek: number } {
  const tz = isValidIanaTimezone(timezone)
    ? timezone.trim()
    : DEFAULT_ALERT_TIMEZONE;

  const formatter = new Intl.DateTimeFormat("en-US", {
    timeZone: tz,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });

  const parts = formatter.formatToParts(date);
  const lookup = (type: Intl.DateTimeFormatPartTypes): number => {
    const found = parts.find((p) => p.type === type)?.value;
    return found ? Number(found) : 0;
  };

  const year = lookup("year");
  const month = lookup("month");
  const day = lookup("day");
  const hour = lookup("hour") % 24;
  const minute = lookup("minute");

  const dayOfWeek = new Date(Date.UTC(year, month - 1, day)).getUTCDay();
  return {
    nowMinutes: hour * 60 + minute,
    dayOfWeek,
  };
}

export function isScheduleItemActiveAt(
  item: RuleScheduleItem,
  atDate: Date = new Date(),
): boolean {
  const startMin = parseHhmmToMinutes(item.startTime, false);
  const endMin = parseHhmmToMinutes(item.endTime, true);
  if (startMin === null || endMin === null) {
    return true;
  }

  const refDate =
    atDate instanceof Date && !Number.isNaN(atDate.getTime())
      ? atDate
      : new Date();
  const { nowMinutes, dayOfWeek } = getLocalClockParts(
    refDate,
    item.timezone || DEFAULT_ALERT_TIMEZONE,
  );

  const days = new Set<number>(
    Array.isArray(item.daysOfWeek)
      ? item.daysOfWeek.filter((d) => Number.isInteger(d) && d >= 0 && d <= 6)
      : [],
  );

  if (startMin === endMin) {
    return days.size === 0 || days.has(dayOfWeek);
  }

  if (startMin < endMin) {
    if (days.size > 0 && !days.has(dayOfWeek)) {
      return false;
    }
    return nowMinutes >= startMin && nowMinutes < endMin;
  }

  // Ca qua đêm (VD: 22:00 -> 06:00)
  if (nowMinutes >= startMin) {
    return days.size === 0 || days.has(dayOfWeek);
  }
  if (nowMinutes < endMin) {
    const prevDay = (dayOfWeek + 6) % 7;
    return days.size === 0 || days.has(prevDay);
  }
  return false;
}

export function isRuleActiveAt(
  schedulesRaw: unknown,
  atDate: Date = new Date(),
): boolean {
  if (!Array.isArray(schedulesRaw) || schedulesRaw.length === 0) {
    return true;
  }
  const validItems = schedulesRaw.filter(
    (s): s is RuleScheduleItem =>
      Boolean(s) &&
      typeof s === "object" &&
      typeof (s as RuleScheduleItem).startTime === "string" &&
      typeof (s as RuleScheduleItem).endTime === "string",
  );
  if (validItems.length === 0) {
    return true;
  }
  return validItems.some((item) => isScheduleItemActiveAt(item, atDate));
}

function normalizeRuleChannels(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const unique = new Set<string>();
  for (const entry of raw) {
    if (typeof entry === "string" && entry.trim()) {
      unique.add(entry.trim().toUpperCase());
    }
  }
  return Array.from(unique);
}

function computeSpecificityScore(rule: AlertRoutingRuleEntity): number {
  let score = 0;
  if (rule.zoneId) score += 8;
  if (rule.siteId) score += 4;
  if (rule.violationCode) score += 2;
  if (rule.ruleCategory) score += 1;
  return score;
}

export class AlertRoutingEngine {
  evaluate(params: {
    context: AlertRoutingContext;
    rules: AlertRoutingRuleEntity[];
    recipientIds: string[];
    userPrefMap: Map<string, Map<string, UserChannelPreferenceRecord>>;
    requestedChannels?: string[] | null;
    webhooksFeatureEnabled?: boolean;
  }): AlertRoutingEvaluationResult {
    const {
      context,
      rules,
      recipientIds,
      userPrefMap,
      requestedChannels,
      webhooksFeatureEnabled = true,
    } = params;

    const normalizedCode = normalizeRuleCode(context.violationCode);
    const normalizedCategory = context.ruleCategory?.trim().toUpperCase();
    const severityUpper = (context.severity || "NORMAL").trim().toUpperCase();
    const severityWeight = SEVERITY_WEIGHT[severityUpper] || 2;
    const requestedSet =
      Array.isArray(requestedChannels) && requestedChannels.length > 0
        ? new Set(requestedChannels.map((c) => c.trim().toUpperCase()))
        : null;

    const matchedRules = (rules || [])
      .filter((rule) => {
        if (!rule || rule.isActive !== true) return false;
        if (rule.siteId && rule.siteId !== context.siteId) return false;
        if (rule.zoneId && rule.zoneId !== context.zoneId) return false;
        if (
          rule.ruleCategory &&
          (!normalizedCategory ||
            rule.ruleCategory.trim().toUpperCase() !== normalizedCategory)
        ) {
          return false;
        }
        if (
          rule.violationCode &&
          normalizeRuleCode(rule.violationCode) !== normalizedCode
        ) {
          return false;
        }
        const minWeight =
          SEVERITY_WEIGHT[(rule.minSeverity || "LOW").toUpperCase()] || 1;
        if (severityWeight < minWeight) return false;
        return isRuleActiveAt(rule.schedules, context.detectedAt);
      })
      .sort((a, b) => {
        const specDiff =
          computeSpecificityScore(b) - computeSpecificityScore(a);
        if (specDiff !== 0) return specDiff;
        return (b.priority || 0) - (a.priority || 0);
      });

    // 1. Global WEBHOOK rules (userId === null) -> deduplicate strictly once per (incidentId, webhookUrl)
    const globalWebhookDeliveries: GlobalWebhookDeliveryPlan[] = [];
    const seenWebhookUrls = new Set<string>();
    const allowWebhookByRequest =
      !requestedSet || requestedSet.has(NOTIFICATION_CHANNEL.WEBHOOK);

    if (webhooksFeatureEnabled && allowWebhookByRequest) {
      for (const rule of matchedRules) {
        if (rule.userId !== null && rule.userId !== undefined) continue;
        const channels = normalizeRuleChannels(rule.channels);
        if (!channels.includes(NOTIFICATION_CHANNEL.WEBHOOK)) continue;
        const webhookUrl = rule.webhookUrl?.trim();
        if (!webhookUrl) continue;

        const dedupKey = `${context.incidentId}::${webhookUrl}`;
        if (seenWebhookUrls.has(dedupKey)) continue;
        seenWebhookUrls.add(dedupKey);

        const persistUserId =
          rule.createdBy && isUuid(rule.createdBy)
            ? rule.createdBy
            : SYSTEM_BROADCAST_USER_ID;

        globalWebhookDeliveries.push({
          ruleId: rule.id,
          ruleName: rule.name,
          webhookUrl,
          webhookSecretEncrypted: rule.webhookSecretEncrypted,
          persistUserId,
        });
      }
    }

    // 2. Global non-webhook rules (áp dụng cho danh sách recipientIds)
    const globalRecipientRules = matchedRules.filter((rule) => {
      if (rule.userId !== null && rule.userId !== undefined) return false;
      const channels = normalizeRuleChannels(rule.channels).filter(
        (ch) => ch !== NOTIFICATION_CHANNEL.WEBHOOK,
      );
      return channels.length > 0;
    });

    const recipientPlans = new Map<string, RecipientRoutingPlan>();

    for (const userId of recipientIds) {
      const userRules = matchedRules.filter((r) => r.userId === userId);
      const effectiveRules =
        userRules.length > 0 ? userRules : globalRecipientRules;

      if (effectiveRules.length > 0) {
        const channelSet = new Set<string>();
        const userWebhookConfigs: RecipientRoutingPlan["userWebhookConfigs"] =
          [];
        const seenUserWebhook = new Set<string>();

        for (const rule of effectiveRules) {
          const ruleChannels = normalizeRuleChannels(rule.channels);
          for (const ch of ruleChannels) {
            if (requestedSet && !requestedSet.has(ch)) continue;
            if (ch === NOTIFICATION_CHANNEL.WEBHOOK) {
              // Chỉ fanout per-user webhook nếu đây là rule riêng của user đó có webhookUrl
              if (rule.userId === userId && rule.webhookUrl?.trim()) {
                const uUrl = rule.webhookUrl.trim();
                if (!seenUserWebhook.has(uUrl) && webhooksFeatureEnabled) {
                  seenUserWebhook.add(uUrl);
                  channelSet.add(ch);
                  userWebhookConfigs.push({
                    ruleId: rule.id,
                    url: uUrl,
                    secretEncrypted: rule.webhookSecretEncrypted,
                  });
                }
              }
              continue;
            }
            channelSet.add(ch);
          }
        }

        recipientPlans.set(userId, {
          userId,
          channels: Array.from(channelSet),
          matchedRuleIds: effectiveRules.map((r) => r.id),
          usedFallbackPreferences: false,
          userWebhookConfigs,
        });
        continue;
      }

      // 3. Fallback 100% về NotificationPreference hiện có khi không có AlertRoutingRule nào khớp
      const prefMap = userPrefMap.get(userId) || new Map();
      const fallbackChannels: string[] = [];

      const inAppPref = prefMap.get(NOTIFICATION_CHANNEL.IN_APP);
      const inAppEnabled = inAppPref ? inAppPref.enabled : true;
      const inAppThreshold = (inAppPref?.severityThreshold ||
        NOTIFICATION_SEVERITY.LOW) as string;
      if (
        (!requestedSet || requestedSet.has(NOTIFICATION_CHANNEL.IN_APP)) &&
        inAppEnabled &&
        severityWeight >= (SEVERITY_WEIGHT[inAppThreshold] || 1)
      ) {
        fallbackChannels.push(NOTIFICATION_CHANNEL.IN_APP);
      }

      const emailPref = prefMap.get(NOTIFICATION_CHANNEL.EMAIL);
      const emailEnabled = emailPref ? emailPref.enabled : true;
      const emailThreshold = (emailPref?.severityThreshold ||
        NOTIFICATION_SEVERITY.HIGH) as string;
      if (
        (!requestedSet || requestedSet.has(NOTIFICATION_CHANNEL.EMAIL)) &&
        emailEnabled &&
        severityWeight >= (SEVERITY_WEIGHT[emailThreshold] || 3)
      ) {
        fallbackChannels.push(NOTIFICATION_CHANNEL.EMAIL);
      }

      const zaloPref = prefMap.get(NOTIFICATION_CHANNEL.ZALO_BOT);
      const zaloEnabled = zaloPref ? zaloPref.enabled : false;
      const zaloThreshold = (zaloPref?.severityThreshold ||
        NOTIFICATION_SEVERITY.HIGH) as string;
      if (
        (!requestedSet || requestedSet.has(NOTIFICATION_CHANNEL.ZALO_BOT)) &&
        zaloEnabled &&
        severityWeight >= (SEVERITY_WEIGHT[zaloThreshold] || 3)
      ) {
        fallbackChannels.push(NOTIFICATION_CHANNEL.ZALO_BOT);
      }

      // Hỗ trợ kênh custom (ngoài 3 kênh preference) nếu caller chỉ định tường minh qua requestedChannels
      if (requestedSet) {
        for (const ch of requestedSet) {
          if (
            ch !== NOTIFICATION_CHANNEL.IN_APP &&
            ch !== NOTIFICATION_CHANNEL.EMAIL &&
            ch !== NOTIFICATION_CHANNEL.ZALO_BOT &&
            ch !== NOTIFICATION_CHANNEL.WEBHOOK &&
            !fallbackChannels.includes(ch)
          ) {
            fallbackChannels.push(ch);
          }
        }
      }

      recipientPlans.set(userId, {
        userId,
        channels: fallbackChannels,
        matchedRuleIds: [],
        usedFallbackPreferences: true,
        userWebhookConfigs: [],
      });
    }

    return {
      matchedRuleIds: matchedRules.map((r) => r.id),
      globalWebhookDeliveries,
      recipientPlans,
    };
  }
}

export const alertRoutingEngine = new AlertRoutingEngine();
