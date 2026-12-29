import { envConfig } from "../../../config/env.config";
import { NOTIFICATION_CHANNEL } from "../../../common/constants/notification.constant";
import { AppError } from "../../../common/errors/app-error";
import { ERROR_CODE } from "../../../common/errors/error-code";
import { redactBotToken } from "../../../common/services/zalo-bot.client";
import type {
  DispatchZaloResult,
  PpeViolationZaloPayload,
} from "../../zalo-bot/zalo-bot.service";
import {
  ChannelDispatchPayload,
  ChannelDispatchResult,
  INotificationChannelProvider,
} from "./channel-provider.interface";

export interface ZaloBotChannelClient {
  isConfigured?(): boolean;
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

export class ZaloBotChannelProvider implements INotificationChannelProvider {
  public readonly channel = NOTIFICATION_CHANNEL.ZALO_BOT;
  public readonly supportsUserPreferences = true;
  private readonly zaloBot: ZaloBotChannelClient;

  constructor(zaloBot: ZaloBotChannelClient) {
    this.zaloBot = zaloBot;
  }

  isConfigured(): boolean {
    return this.zaloBot.isConfigured ? this.zaloBot.isConfigured() : true;
  }

  validateRecipient(payload: ChannelDispatchPayload): void {
    if (
      envConfig.nodeEnv === "production" &&
      this.zaloBot.isConfigured &&
      !this.zaloBot.isConfigured()
    ) {
      throw new AppError(
        "Dịch vụ Zalo Bot chưa được cấu hình trên môi trường production",
        503,
        ERROR_CODE.CONFIGURATION_ERROR,
      );
    }

    if (!payload.zaloChatId || !payload.zaloChatId.trim()) {
      throw new AppError(
        `Kênh ZALO_BOT yêu cầu người dùng ${payload.userId} đã liên kết tài khoản Zalo Bot`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
  }

  async dispatch(payload: ChannelDispatchPayload): Promise<ChannelDispatchResult> {
    const chatId = payload.zaloChatId?.trim();
    if (!chatId) {
      return {
        channel: this.channel,
        status: "FAILED",
        errorMessage: `Missing zaloChatId for user ${payload.userId}`,
      };
    }

    try {
      if (payload.incidentAlert) {
        const alert = payload.incidentAlert;
        const res = await this.zaloBot.dispatchPpeViolationAlert(chatId, {
          incidentId: alert.incidentId,
          violationType: alert.violationType,
          displayName: alert.displayName,
          ruleCategory: alert.ruleCategory,
          severity: alert.severity,
          cameraCode: alert.cameraCode,
          zoneName: alert.zoneName,
          siteName: alert.siteName,
          detectedAt: alert.detectedAt,
          evidenceUrl: alert.evidenceUrl,
          referenceEvidenceUrl: alert.referenceEvidenceUrl,
          preloadedAsset: alert.evidenceAsset ?? null,
          description: alert.description,
          renderedSummary: alert.renderedSummary,
        });
        return {
          channel: this.channel,
          status: "SENT",
          externalMessageId: res?.messageId,
        };
      }

      const res = await this.zaloBot.dispatchGenericMessage(chatId, {
        title: payload.title,
        content: payload.content,
        severity: payload.severity,
        actionUrl: payload.actionUrl,
      });
      return {
        channel: this.channel,
        status: "SENT",
        externalMessageId: res?.messageId,
      };
    } catch (err: any) {
      const safeErr = redactBotToken(err?.message || String(err));
      console.warn(
        `[ZaloBotChannelProvider] Không thể gửi tin nhắn Zalo Bot tới user ${payload.userId}:`,
        safeErr,
      );
      return {
        channel: this.channel,
        status: "FAILED",
        errorMessage: safeErr,
      };
    }
  }
}
