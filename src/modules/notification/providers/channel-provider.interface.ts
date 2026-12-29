import type { InternalEvidenceAsset } from "../../zalo-bot/zalo-evidence.fetcher";

export interface ChannelDispatchPayload {
  notificationId?: string;
  userId: string;
  incidentId?: string | null;
  title: string;
  content: string;
  renderedHtml?: string;
  severity: string;
  channel: string;
  actionUrl?: string;
  metadata?: Record<string, unknown>;
  // Channel-specific recipient context resolved prior to dispatch
  recipientEmail?: string;
  zaloChatId?: string;
  webhookConfig?: {
    url: string;
    secret?: string;
    headers?: Record<string, string>;
  };
  // PPE rich alert payload (when dispatching incident alerts)
  incidentAlert?: {
    incidentId: string;
    violationType: string;
    ruleCategory?: string;
    displayName?: string;
    severity: string;
    siteId?: string;
    zoneId?: string;
    cameraId?: string;
    cameraCode?: string;
    siteName?: string;
    zoneName?: string;
    detectedAt?: Date | string;
    evidenceUrl?: string;
    referenceEvidenceUrl?: string;
    evidenceAsset?: InternalEvidenceAsset | null;
    referenceEvidenceAsset?: InternalEvidenceAsset | null;
    description?: string;
    renderedSummary?: string;
  };
}

export interface ChannelDispatchResult {
  channel: string;
  status: "SENT" | "FAILED" | "SKIPPED";
  externalMessageId?: string;
  errorMessage?: string;
}

export interface INotificationChannelProvider {
  readonly channel: string;
  readonly supportsUserPreferences?: boolean;
  isConfigured?(): boolean;
  validateRecipient?(payload: ChannelDispatchPayload): Promise<void> | void;
  dispatch(payload: ChannelDispatchPayload): Promise<ChannelDispatchResult>;
}
