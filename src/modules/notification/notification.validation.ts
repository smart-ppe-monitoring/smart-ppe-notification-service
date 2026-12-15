import { z } from "zod";
import {
  isPublicHttpUrl,
  isSafeEvidenceUrl,
} from "../../common/helpers/url.helper";
import {
  VIETNAM_DATE_REGEX,
  ISO_DATE_REGEX,
} from "../../common/constants/date.constant";
import { getVietnamDayRange } from "../../common/helpers/date.helper";
import { envConfig } from "../../config/env.config";
import {
  ALL_NOTIFICATION_CHANNELS,
  NOTIFICATION_CHANNEL,
  NOTIFICATION_SEVERITY,
  NOTIFICATION_STATUS,
  SUPPORTED_PREFERENCE_CHANNELS,
} from "../../common/constants/notification.constant";

const dateFilterStringSchema = z
  .string()
  .trim()
  .max(50, "Định dạng ngày tối đa 50 ký tự")
  .refine((val) => {
    if (!val) return false;
    if (VIETNAM_DATE_REGEX.test(val) || ISO_DATE_REGEX.test(val)) {
      try {
        getVietnamDayRange(val);
        return true;
      } catch {
        return false;
      }
    }
    return !Number.isNaN(Date.parse(val));
  }, "Ngày không hợp lệ (hỗ trợ DD/MM/YYYY, YYYY-MM-DD hoặc ISO 8601)");

function resolveDateBoundaryMs(value: string, bound: "start" | "end"): number {
  if (VIETNAM_DATE_REGEX.test(value) || ISO_DATE_REGEX.test(value)) {
    const range = getVietnamDayRange(value);
    return (bound === "start" ? range.startOfDay : range.endOfDay).getTime();
  }
  return new Date(value).getTime();
}

export const listNotificationsSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  isRead: z
    .string()
    .optional()
    .transform((v) =>
      v === "true" ? true : v === "false" ? false : undefined,
    ),
  status: z.enum(["PENDING", "SENT", "FAILED", "READ"]).optional(),
  severity: z.enum(["LOW", "NORMAL", "MEDIUM", "HIGH", "CRITICAL"]).optional(),
  channel: z
    .enum(ALL_NOTIFICATION_CHANNELS)
    .optional(),
  incidentId: z.string().uuid("Invalid incident ID").optional(),
  type: z.string().optional(),
  search: z.string().trim().max(200).optional(),
  fromDate: z.string().datetime({ offset: true }).optional(),
  toDate: z.string().datetime({ offset: true }).optional(),
  archived: z
    .enum(["true", "false"])
    .transform((v) => v === "true")
    .optional(),
});

export const notificationIdParamSchema = z.object({
  id: z.string().uuid("Invalid notification ID"),
});

export const emailIdParamSchema = z.object({
  id: z.string().uuid("Invalid email ID"),
});

export const templateIdParamSchema = z.object({
  id: z.string().uuid("Invalid template ID"),
});

export const templateCodeParamSchema = z.object({
  code: z.string().min(1, "Template code is required"),
});

// ─────────────────────────────────────────────
// PPE Incident Notification Dispatch Validation
// ─────────────────────────────────────────────

export const dispatchIncidentNotificationSchema = z.object({
  incidentId: z.string().uuid("Mã sự cố incidentId không hợp lệ"),
  siteId: z.string().uuid("Mã công trường siteId không hợp lệ").optional(),
  cameraId: z.string().uuid("Mã camera cameraId không hợp lệ").optional(),
  cameraCode: z.string().optional(),
  siteName: z.string().optional(),
  violationType: z.string().min(1, "Loại vi phạm không được để trống"),
  severity: z.enum(["LOW", "NORMAL", "MEDIUM", "HIGH", "CRITICAL"], {
    errorMap: () => ({ message: "Mức độ nghiêm trọng severity không hợp lệ" }),
  }),
  description: z.string().optional(),
  evidenceUrl: z
    .string()
    .refine(
      (url) =>
        !url ||
        isSafeEvidenceUrl(url, {
          minioEndpoint: envConfig.minio.endpoint,
          bucketName: envConfig.minio.bucketEvidences,
        }),
      "evidenceUrl phải là đường dẫn bằng chứng nội bộ hoặc URL HTTP/HTTPS hợp lệ",
    )
    .optional(),
  referenceEvidenceUrl: z
    .string()
    .refine(
      (url) =>
        !url ||
        isSafeEvidenceUrl(url, {
          minioEndpoint: envConfig.minio.endpoint,
          bucketName: envConfig.minio.bucketEvidences,
        }),
      "referenceEvidenceUrl phải là đường dẫn bằng chứng nội bộ hoặc URL HTTP/HTTPS hợp lệ",
    )
    .optional(),
  detectedAt: z.coerce.date().optional(),
  recipientUserIds: z
    .array(z.string().uuid("Mã người dùng không hợp lệ"))
    .max(500, "Maximum 500 recipients per request")
    .optional(),
  channels: z
    .array(z.enum(ALL_NOTIFICATION_CHANNELS))
    .optional(),
  recipientEmails: z.union([z.record(z.string().email()), z.array(z.string().email())]).optional(),
  recipientUsers: z.array(z.object({ id: z.string().uuid(), email: z.string().email().optional() })).optional(),
});

export const dispatchIncidentCommentNotificationSchema = z.object({
  incidentId: z.string().uuid("Mã sự cố incidentId không hợp lệ"),
  commentId: z.string().uuid("Mã bình luận commentId không hợp lệ").optional(),
  siteId: z.string().uuid("Mã công trường siteId không hợp lệ").optional(),
  cameraId: z.string().uuid("Mã camera cameraId không hợp lệ").optional(),
  cameraCode: z.string().max(100).optional(),
  siteName: z.string().max(200).optional(),
  violationType: z.string().max(100).optional(),
  authorId: z.string().uuid("Mã tác giả authorId không hợp lệ"),
  authorName: z.string().max(150).optional(),
  authorEmail: z.string().email("Email tác giả không hợp lệ").optional(),
  authorRole: z.string().max(50).optional(),
  comment: z.string().trim().min(1, "Nội dung bình luận không được để trống").max(2000),
  assignedUserIds: z
    .array(z.string().uuid("Mã người được phân công không hợp lệ"))
    .optional(),
  participantUserIds: z
    .array(z.string().uuid("Mã người tham gia không hợp lệ"))
    .optional(),
  createdAt: z.union([z.string(), z.coerce.date()]).optional(),
});

// ─────────────────────────────────────────────
// User Notification Preference Validation
// ─────────────────────────────────────────────

export const updateNotificationPreferenceSchema = z.object({
  channel: z.enum(SUPPORTED_PREFERENCE_CHANNELS, {
    errorMap: () => ({
      message: "Kênh cấu hình thông báo cá nhân chỉ hỗ trợ IN_APP, EMAIL và ZALO_BOT",
    }),
  }),
  enabled: z.boolean({ required_error: "Trạng thái bật/tắt enabled là bắt buộc" }),
  severityThreshold: z
    .enum(["LOW", "NORMAL", "MEDIUM", "HIGH", "CRITICAL"])
    .optional()
    .default("LOW"),
});

// ─────────────────────────────────────────────
// Admin Send / Broadcast Validation
// ─────────────────────────────────────────────

export const sendNotificationSchema = z.object({
  userIds: z
    .array(z.string().uuid("Invalid user ID"))
    .min(1, "At least one userId is required")
    .max(500, "Maximum 500 userIds per request"),
  channels: z
    .array(z.enum(ALL_NOTIFICATION_CHANNELS))
    .min(1, "At least one channel is required"),
  title: z.string().min(1, "Title is required").max(255, "Title must not exceed 255 characters"),
  content: z.string().min(1, "Content is required").max(10000, "Content must not exceed 10000 characters"),
  severity: z
    .enum(["LOW", "NORMAL", "MEDIUM", "HIGH", "CRITICAL"])
    .optional()
    .default("NORMAL"),
  incidentId: z.string().uuid().optional(),
  type: z
    .enum(["SYSTEM", "ALERT", "INFO", "SUCCESS", "WARNING", "PPE_VIOLATION"])
    .optional(),
  priority: z.enum(["LOW", "NORMAL", "HIGH", "CRITICAL"]).optional(),
  actionUrl: z
    .string()
    .refine(
      (url) => isPublicHttpUrl(url),
      "actionUrl must be a valid public HTTPS URL (private IP and localhost are not allowed in production)",
    )
    .optional(),
  metadata: z.record(z.unknown()).optional(),
  templateKey: z.string().optional(),
  templateData: z.record(z.unknown()).optional(),
  recipientEmails: z
    .union([z.record(z.string().email()), z.array(z.string().email())])
    .optional(),
});

export const broadcastNotificationSchema = z.object({
  title: z.string().min(1, "Title is required").max(255, "Title must not exceed 255 characters"),
  content: z.string().min(1, "Content is required").max(10000, "Content must not exceed 10000 characters"),
  severity: z
    .enum(["LOW", "NORMAL", "MEDIUM", "HIGH", "CRITICAL"])
    .optional()
    .default("NORMAL"),
  type: z
    .enum(["SYSTEM", "ALERT", "INFO", "SUCCESS", "WARNING", "PPE_VIOLATION"])
    .optional(),
  priority: z.enum(["LOW", "NORMAL", "HIGH", "CRITICAL"]).optional(),
  actionUrl: z
    .string()
    .refine(
      (url) => isPublicHttpUrl(url),
      "actionUrl must be a valid public HTTPS URL (private IP and localhost are not allowed in production)",
    )
    .optional(),
  metadata: z.record(z.unknown()).optional(),
});

export const listEmailsSchema = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    status: z.enum(["PENDING", "PROCESSING", "SENT", "FAILED"]).optional(),
    toEmail: z.string().optional(),
    userId: z.string().uuid().optional(),
    fromDate: dateFilterStringSchema.optional(),
    toDate: dateFilterStringSchema.optional(),
  })
  .refine(
    (data) => {
      if (!data.fromDate || !data.toDate) return true;
      return (
        resolveDateBoundaryMs(data.fromDate, "start") <=
        resolveDateBoundaryMs(data.toDate, "end")
      );
    },
    {
      message: "fromDate phải nhỏ hơn hoặc bằng toDate",
      path: ["fromDate"],
    },
  );

// ─────────────────────────────────────────────
// Notification Template Validation
// ─────────────────────────────────────────────

export const createNotificationTemplateSchema = z.object({
  code: z
    .string()
    .min(2, "Code must be at least 2 characters")
    .max(50, "Code must not exceed 50 characters")
    .regex(
      /^[A-Z0-9_]+$/,
      "Code must contain only uppercase letters, numbers, and underscores",
    ),
  name: z.string().min(1, "Name is required").max(150, "Name must not exceed 150 characters"),
  channel: z
    .enum(ALL_NOTIFICATION_CHANNELS)
    .default("IN_APP"),
  subjectTemplate: z.string().max(255, "Subject template must not exceed 255 characters").nullable().optional(),
  contentTemplate: z.string().min(1, "contentTemplate cannot be empty").max(50000, "contentTemplate must not exceed 50000 characters").optional(),
  status: z.enum(["ACTIVE", "INACTIVE"]).default("ACTIVE"),
  // Các trường tương thích ngược
  description: z.string().max(500).optional(),
  channels: z
    .array(z.enum(ALL_NOTIFICATION_CHANNELS))
    .optional(),
  subject: z.string().max(255).optional(),
  title: z.string().max(255).optional(),
  content: z.string().max(50000, "content must not exceed 50000 characters").optional(),
  variables: z.array(z.string()).default([]),
  isActive: z.boolean().default(true),
}).refine(
  (data) => Boolean(data.contentTemplate || data.content),
  {
    message: "Either contentTemplate or content must be provided",
    path: ["contentTemplate"],
  },
);

export const updateNotificationTemplateSchema = z.object({
  name: z.string().min(1, "Name is required").max(150, "Name must not exceed 150 characters").optional(),
  channel: z
    .enum(ALL_NOTIFICATION_CHANNELS)
    .optional(),
  subjectTemplate: z.string().max(255, "Subject template must not exceed 255 characters").nullable().optional(),
  contentTemplate: z.string().min(1, "contentTemplate cannot be empty").max(50000, "contentTemplate must not exceed 50000 characters").optional(),
  status: z.enum(["ACTIVE", "INACTIVE"]).optional(),
  // Các trường tương thích ngược
  description: z.string().max(500).optional(),
  channels: z
    .array(z.enum(ALL_NOTIFICATION_CHANNELS))
    .optional(),
  subject: z.string().max(255).optional(),
  title: z.string().max(255).optional(),
  content: z.string().max(50000, "content must not exceed 50000 characters").optional(),
  variables: z.array(z.string()).optional(),
  isActive: z.boolean().optional(),
});

export const listNotificationTemplatesSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  channel: z.enum(ALL_NOTIFICATION_CHANNELS).optional(),
  status: z.enum(["ACTIVE", "INACTIVE"]).optional(),
  isActive: z
    .string()
    .optional()
    .transform((v) =>
      v === "true" ? true : v === "false" ? false : undefined,
    ),
  search: z.string().optional(),
});

export const previewNotificationTemplateSchema = z.object({
  variables: z.record(z.unknown()).default({}),
});

export const testSendNotificationTemplateSchema = z.object({
  toEmail: z.string().email("Invalid email address").optional(),
  variables: z.record(z.unknown()).default({}),
  channels: z
    .array(z.enum(ALL_NOTIFICATION_CHANNELS))
    .optional(),
});
