import http from "node:http";
import https from "node:https";
import net from "node:net";
import { envConfig } from "../../../config/env.config";
import {
  NOTIFICATION_CHANNEL,
  WEBHOOK_SIGNATURE_HEADER,
  WEBHOOK_TIMESTAMP_HEADER,
} from "../../../common/constants/notification.constant";
import { FEATURE_FLAGS } from "../../../common/constants/system-config.constant";
import { AppError } from "../../../common/errors/app-error";
import { ERROR_CODE } from "../../../common/errors/error-code";
import { signHmacSha256 } from "../../../common/helpers/crypto.helper";
import {
  DnsValidationOptions,
  SafeRedirectOptions,
  assertSafePublicUrl,
  isPublicHttpUrl,
  resolveAndValidateDns,
} from "../../../common/helpers/url.helper";
import {
  SystemConfigCacheService,
  systemConfigCacheService,
} from "../../../common/services/system-config-cache.service";
import {
  ChannelDispatchPayload,
  ChannelDispatchResult,
  INotificationChannelProvider,
} from "./channel-provider.interface";

export interface PinnedHttpPostParams {
  url: URL;
  pinnedAddresses: Array<{ address: string; family: 4 | 6 }>;
  headers: Record<string, string>;
  body: string;
  timeoutMs: number;
}

export interface PinnedHttpPostResponse {
  statusCode: number;
  body: string;
  headers?: Record<string, string | string[] | undefined>;
}

export type PinnedHttpPostFn = (
  params: PinnedHttpPostParams,
) => Promise<PinnedHttpPostResponse>;

export interface WebhookChannelProviderOptions {
  allowPrivate?: boolean;
  defaultUrl?: string;
  defaultSecret?: string;
  timeoutMs?: number;
  dnsLookup?: DnsValidationOptions["dnsLookup"];
  redirectChecker?: SafeRedirectOptions["httpFetcher"];
  httpPostImpl?: PinnedHttpPostFn;
  systemConfigCache?: Pick<SystemConfigCacheService, "isFeatureEnabled">;
}

export async function executePinnedHttpPost(
  params: PinnedHttpPostParams,
): Promise<PinnedHttpPostResponse> {
  const { url, pinnedAddresses, headers, body, timeoutMs } = params;
  const isHttps = url.protocol === "https:";
  const client = isHttps ? https : http;
  const cleanHostname = url.hostname.replace(/^\[|\]$/g, "");

  return new Promise<PinnedHttpPostResponse>((resolve, reject) => {
    const req = client.request(
      {
        protocol: url.protocol,
        hostname: cleanHostname,
        port: url.port || (isHttps ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method: "POST",
        headers: {
          Host: url.host,
          ...headers,
          "Content-Length": String(Buffer.byteLength(body, "utf8")),
        },
        ...(pinnedAddresses.length > 1
          ? ({ autoSelectFamily: true } as Record<string, unknown>)
          : {}),
        ...(isHttps ? { servername: cleanHostname } : {}),
        lookup: (_hostname, lookupOpts: any, cb?: any) => {
          const callback = typeof lookupOpts === "function" ? lookupOpts : cb;
          if (!callback) return;
          if (
            lookupOpts &&
            typeof lookupOpts === "object" &&
            lookupOpts.all
          ) {
            callback(null, pinnedAddresses);
            return;
          }
          const reqFamily =
            lookupOpts && typeof lookupOpts === "object"
              ? lookupOpts.family
              : 0;
          const chosen =
            (reqFamily === 4 || reqFamily === 6
              ? pinnedAddresses.find((entry) => entry.family === reqFamily)
              : undefined) ?? pinnedAddresses[0];
          callback(null, chosen.address, chosen.family);
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        const maxResponseBytes = 64 * 1024;
        res.on("data", (chunk: Buffer) => {
          if (totalBytes < maxResponseBytes) {
            chunks.push(chunk);
          }
          totalBytes += chunk.length;
        });
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode || 0,
            body: Buffer.concat(chunks).toString("utf8"),
            headers: res.headers,
          });
        });
      },
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`Webhook request timeout after ${timeoutMs}ms`));
    });
    req.on("error", reject);
    req.write(body, "utf8");
    req.end();
  });
}

export class WebhookChannelProvider implements INotificationChannelProvider {
  public readonly channel = NOTIFICATION_CHANNEL.WEBHOOK;
  public readonly supportsUserPreferences = false;

  private readonly allowPrivateOverride?: boolean;
  private readonly defaultUrlOverride?: string;
  private readonly defaultSecretOverride?: string;
  private readonly timeoutMsOverride?: number;
  private readonly dnsLookup?: DnsValidationOptions["dnsLookup"];
  private readonly redirectChecker?: SafeRedirectOptions["httpFetcher"];
  private readonly httpPostImpl: PinnedHttpPostFn;
  private readonly systemConfigCache: Pick<
    SystemConfigCacheService,
    "isFeatureEnabled"
  >;

  constructor(options: WebhookChannelProviderOptions = {}) {
    this.allowPrivateOverride = options.allowPrivate;
    this.defaultUrlOverride = options.defaultUrl;
    this.defaultSecretOverride = options.defaultSecret;
    this.timeoutMsOverride = options.timeoutMs;
    this.dnsLookup = options.dnsLookup;
    this.redirectChecker = options.redirectChecker;
    this.httpPostImpl = options.httpPostImpl || executePinnedHttpPost;
    this.systemConfigCache = options.systemConfigCache || systemConfigCacheService;
  }

  private get allowPrivate(): boolean {
    return this.allowPrivateOverride ?? envConfig.webhook.allowPrivate ?? false;
  }

  private getDefaultUrl(): string {
    return (this.defaultUrlOverride ?? envConfig.webhook.defaultUrl ?? "").trim();
  }

  private getDefaultSecret(): string {
    return this.defaultSecretOverride ?? envConfig.webhook.defaultSecret ?? "";
  }

  private resolveTargetConfig(payload: ChannelDispatchPayload): {
    url: string;
    secret: string;
    headers?: Record<string, string>;
  } {
    const metadataUrl =
      typeof payload.metadata?.webhookUrl === "string"
        ? payload.metadata.webhookUrl.trim()
        : "";
    const metadataSecret =
      typeof payload.metadata?.webhookSecret === "string"
        ? payload.metadata.webhookSecret
        : "";

    const url = (
      payload.webhookConfig?.url ||
      metadataUrl ||
      this.getDefaultUrl()
    ).trim();
    const secret =
      payload.webhookConfig?.secret || metadataSecret || this.getDefaultSecret();

    return {
      url,
      secret,
      headers: payload.webhookConfig?.headers,
    };
  }

  isConfigured(): boolean {
    return this.getDefaultUrl().length > 0;
  }

  validateRecipient(payload: ChannelDispatchPayload): void {
    const { url } = this.resolveTargetConfig(payload);
    if (!url) {
      throw new AppError(
        "Kênh WEBHOOK chưa được cấu hình endpoint đích hợp lệ",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }
    if (!isPublicHttpUrl(url, { allowPrivate: this.allowPrivate })) {
      throw new AppError(
        "URL Webhook không hợp lệ hoặc trỏ về địa chỉ IP nội bộ bị chặn (SSRF)",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
  }

  async dispatch(payload: ChannelDispatchPayload): Promise<ChannelDispatchResult> {
    const enabled = await this.systemConfigCache.isFeatureEnabled(
      FEATURE_FLAGS.WEBHOOKS_ENABLED,
      true,
    );
    if (!enabled) {
      return {
        channel: this.channel,
        status: "SKIPPED",
        errorMessage: "Webhooks feature flag is disabled",
      };
    }

    const { url, secret, headers: extraHeaders } = this.resolveTargetConfig(payload);
    if (!url) {
      return {
        channel: this.channel,
        status: "FAILED",
        errorMessage: "Webhook endpoint URL is not configured",
      };
    }

    const timeoutMs =
      this.timeoutMsOverride ?? envConfig.webhook.timeoutMs ?? 10_000;

    try {
      await assertSafePublicUrl(url, {
        allowPrivate: this.allowPrivate,
        timeoutMs: Math.min(timeoutMs, 5000),
        dnsLookup: this.dnsLookup,
        httpFetcher:
          this.redirectChecker ??
          (this.httpPostImpl !== executePinnedHttpPost
            ? async () => ({ status: 200, headers: {} })
            : undefined),
      });

      const parsedUrl = new URL(url);
      const dnsResult = await resolveAndValidateDns(parsedUrl.hostname, {
        allowPrivate: this.allowPrivate,
        dnsLookup: this.dnsLookup,
      });

      if (!dnsResult.isValid) {
        return {
          channel: this.channel,
          status: "FAILED",
          errorMessage: dnsResult.reason || "SSRF DNS validation failed",
        };
      }

      const pinnedAddresses = dnsResult.ips
        .map((ip) => ip.trim().replace(/^\[|\]$/g, ""))
        .map((ip) => ({ address: ip, family: net.isIP(ip) }))
        .filter(
          (entry): entry is { address: string; family: 4 | 6 } =>
            entry.family === 4 || entry.family === 6,
        )
        .sort((a, b) => a.family - b.family);

      if (pinnedAddresses.length === 0) {
        return {
          channel: this.channel,
          status: "FAILED",
          errorMessage: `No valid IP resolved for webhook host '${parsedUrl.hostname}'`,
        };
      }

      const webhookBody = JSON.stringify({
        event: payload.incidentAlert
          ? "ppe.incident.alert"
          : "notification.dispatched",
        notificationId: payload.notificationId ?? null,
        incidentId: payload.incidentId ?? payload.incidentAlert?.incidentId ?? null,
        userId: payload.userId,
        severity: payload.severity,
        title: payload.title,
        content: payload.content,
        ...(payload.actionUrl ? { actionUrl: payload.actionUrl } : {}),
        ...(payload.incidentAlert
          ? {
              incident: {
                incidentId: payload.incidentAlert.incidentId,
                violationType: payload.incidentAlert.violationType,
                ruleCategory: payload.incidentAlert.ruleCategory,
                displayName: payload.incidentAlert.displayName,
                severity: payload.incidentAlert.severity,
                siteId: payload.incidentAlert.siteId,
                siteName: payload.incidentAlert.siteName,
                zoneId: payload.incidentAlert.zoneId,
                zoneName: payload.incidentAlert.zoneName,
                cameraId: payload.incidentAlert.cameraId,
                cameraCode: payload.incidentAlert.cameraCode,
                detectedAt: payload.incidentAlert.detectedAt,
                evidenceUrl: payload.incidentAlert.evidenceUrl,
                referenceEvidenceUrl:
                  payload.incidentAlert.referenceEvidenceUrl,
              },
            }
          : {}),
        ...(payload.metadata ? { metadata: payload.metadata } : {}),
        timestamp: new Date().toISOString(),
      });

      const headers: Record<string, string> = {
        "Content-Type": "application/json; charset=utf-8",
        Accept: "application/json",
        "User-Agent": "SmartPPE-Notification-Webhook/1.0",
        ...(extraHeaders || {}),
      };

      if (secret) {
        const signed = signHmacSha256(webhookBody, secret);
        headers[WEBHOOK_SIGNATURE_HEADER] = signed.header;
        headers[WEBHOOK_TIMESTAMP_HEADER] = String(signed.timestamp);
      }

      const response = await this.httpPostImpl({
        url: parsedUrl,
        pinnedAddresses,
        headers,
        body: webhookBody,
        timeoutMs,
      });

      if (response.statusCode >= 200 && response.statusCode < 300) {
        return {
          channel: this.channel,
          status: "SENT",
        };
      }

      return {
        channel: this.channel,
        status: "FAILED",
        errorMessage: `Webhook endpoint returned HTTP ${response.statusCode}`,
      };
    } catch (err: any) {
      return {
        channel: this.channel,
        status: "FAILED",
        errorMessage: err?.message || String(err),
      };
    }
  }
}
