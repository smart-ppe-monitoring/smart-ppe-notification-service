import { NOTIFICATION_CHANNEL } from "../../../common/constants/notification.constant";
import { AppError } from "../../../common/errors/app-error";
import { ERROR_CODE } from "../../../common/errors/error-code";
import { escapeHtml, maskEmail } from "../../../common/helpers/template.helper";
import {
  EmailTemplateService,
  emailTemplateService,
} from "../../../common/services/email-template.service";
import { mailService, MailService } from "../../../common/services/mail.service";
import { mailConfig } from "../../../config/mail.config";
import {
  ChannelDispatchPayload,
  ChannelDispatchResult,
  INotificationChannelProvider,
} from "./channel-provider.interface";

export class EmailChannelProvider implements INotificationChannelProvider {
  public readonly channel = NOTIFICATION_CHANNEL.EMAIL;
  public readonly supportsUserPreferences = true;
  private readonly mail: Pick<
    MailService,
    "sendPpeViolationAlertEmail" | "sendRaw"
  >;
  private readonly templateService: Pick<EmailTemplateService, "baseLayout">;

  constructor(
    mail?: Pick<MailService, "sendPpeViolationAlertEmail" | "sendRaw">,
    templateService?: Pick<EmailTemplateService, "baseLayout">,
  ) {
    this.mail = mail || mailService;
    this.templateService = templateService || emailTemplateService;
  }

  isConfigured(): boolean {
    return mailConfig.isConfigured;
  }

  validateRecipient(payload: ChannelDispatchPayload): void {
    if (!payload.recipientEmail || !payload.recipientEmail.trim()) {
      throw new AppError(
        `Kênh EMAIL yêu cầu cung cấp địa chỉ email người nhận cho người dùng ${payload.userId}`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
  }

  async dispatch(payload: ChannelDispatchPayload): Promise<ChannelDispatchResult> {
    const recipientEmail = payload.recipientEmail?.trim();
    if (!recipientEmail) {
      return {
        channel: this.channel,
        status: "FAILED",
        errorMessage: `Missing recipientEmail for user ${payload.userId}`,
      };
    }

    try {
      if (payload.incidentAlert) {
        const alert = payload.incidentAlert;
        await this.mail.sendPpeViolationAlertEmail(recipientEmail, {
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
          evidenceAsset: alert.evidenceAsset,
          referenceEvidenceAsset: alert.referenceEvidenceAsset,
          description: alert.description,
          renderedSummary: alert.renderedSummary,
        });
      } else {
        const safeSubject = payload.title.replace(/[\r\n]+/g, " ").trim();
        const html =
          payload.renderedHtml ??
          this.templateService.baseLayout(
            safeSubject,
            `<p>${escapeHtml(payload.content).replace(/\r?\n/g, "<br/>")}</p>`,
          );
        await this.mail.sendRaw(recipientEmail, safeSubject, html);
      }

      return {
        channel: this.channel,
        status: "SENT",
      };
    } catch (err: any) {
      const msg = err?.message || String(err);
      console.warn(
        `[EmailChannelProvider] Không thể gửi EMAIL tới ${maskEmail(recipientEmail)}:`,
        msg,
      );
      return {
        channel: this.channel,
        status: "FAILED",
        errorMessage: msg,
      };
    }
  }
}
