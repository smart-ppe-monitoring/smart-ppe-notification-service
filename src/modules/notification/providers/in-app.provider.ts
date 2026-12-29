import { NOTIFICATION_CHANNEL } from "../../../common/constants/notification.constant";
import { sseManagerService, SseManagerService } from "../../../common/services/sse-manager.service";
import {
  ChannelDispatchPayload,
  ChannelDispatchResult,
  INotificationChannelProvider,
} from "./channel-provider.interface";

export class InAppChannelProvider implements INotificationChannelProvider {
  public readonly channel: string;
  public readonly supportsUserPreferences = true;
  private readonly sse: Pick<SseManagerService, "sendToUser">;

  constructor(
    sse?: Pick<SseManagerService, "sendToUser">,
    channel: string = NOTIFICATION_CHANNEL.IN_APP,
  ) {
    this.sse = sse || sseManagerService;
    this.channel = channel;
  }

  isConfigured(): boolean {
    return true;
  }

  async dispatch(payload: ChannelDispatchPayload): Promise<ChannelDispatchResult> {
    if (payload.incidentAlert) {
      const alert = payload.incidentAlert;
      this.sse.sendToUser(payload.userId, {
        type: "notification:ppe_violation",
        data: {
          incidentId: alert.incidentId,
          siteId: alert.siteId,
          zoneId: alert.zoneId,
          zoneName: alert.zoneName,
          cameraId: alert.cameraId,
          cameraCode: alert.cameraCode,
          siteName: alert.siteName,
          violationType: alert.violationType,
          ruleCategory: alert.ruleCategory,
          displayName: alert.displayName,
          severity: alert.severity,
          title: payload.title,
          content: payload.content,
          evidenceUrl: alert.evidenceUrl,
          referenceEvidenceUrl: alert.referenceEvidenceUrl,
          detectedAt: alert.detectedAt || new Date().toISOString(),
        },
      });
    } else {
      this.sse.sendToUser(payload.userId, {
        type: "notification:new",
        data: {
          ...(payload.notificationId ? { id: payload.notificationId } : {}),
          title: payload.title,
          content: payload.content,
          severity: payload.severity,
          ...(payload.actionUrl ? { actionUrl: payload.actionUrl } : {}),
          ...(payload.metadata ? { metadata: payload.metadata } : {}),
          createdAt: new Date().toISOString(),
        },
      });
    }

    return {
      channel: this.channel,
      status: "SENT",
    };
  }
}
