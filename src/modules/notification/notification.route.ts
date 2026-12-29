import { Router } from "express";
import { NotificationController, notificationController } from "./notification.controller";
import { authMiddleware } from "../../middlewares/auth.middleware";
import { maintenanceGuard } from "../../middlewares/maintenance.middleware";
import { requireInternalServiceToken } from "../../middlewares/internal-auth.middleware";
import { streamTicketRateLimitMiddleware } from "../../middlewares/rate-limit.middleware";
import { requirePermission, requireAnyPermission } from "../../middlewares/permission.middleware";
import { validate } from "../../middlewares/validate.middleware";
import {
  listNotificationsSchema,
  notificationIdParamSchema,
  dispatchIncidentNotificationSchema,
  dispatchIncidentCommentNotificationSchema,
  updateNotificationPreferenceSchema,
  sendNotificationSchema,
  broadcastNotificationSchema,
  listEmailsSchema,
  emailIdParamSchema,
  listNotificationTemplatesSchema,
  templateCodeParamSchema,
  templateIdParamSchema,
  createNotificationTemplateSchema,
  updateNotificationTemplateSchema,
  previewNotificationTemplateSchema,
  testSendNotificationTemplateSchema,
  listAlertRoutingRulesSchema,
  createAlertRoutingRuleSchema,
  updateAlertRoutingRuleSchema,
  routingRuleIdParamSchema,
} from "./notification.validation";
import { PERMISSIONS } from "../../common/constants/permission.constant";

const controller = notificationController;

export const notificationInternalRouter = Router();

notificationInternalRouter.post(
  "/trigger-incident",
  requireInternalServiceToken,
  validate(dispatchIncidentNotificationSchema),
  controller.dispatchInternalIncidentNotification,
);

notificationInternalRouter.post(
  "/trigger-incident-comment",
  requireInternalServiceToken,
  validate(dispatchIncidentCommentNotificationSchema),
  controller.dispatchInternalIncidentCommentNotification,
);

const router = Router();

// Internal M2M trigger endpoint for Incident Service (no User JWT required, fail-closed M2M token)
router.post(
  "/internal/trigger-incident",
  requireInternalServiceToken,
  validate(dispatchIncidentNotificationSchema),
  controller.dispatchInternalIncidentNotification,
);

router.post(
  "/internal/trigger-incident-comment",
  requireInternalServiceToken,
  validate(dispatchIncidentCommentNotificationSchema),
  controller.dispatchInternalIncidentCommentNotification,
);

router.use(authMiddleware);
router.use(maintenanceGuard());

// ─────────────────────────────────────────────
// Realtime SSE Stream & Ticket
// ─────────────────────────────────────────────
// SEC-43: Gắn authRateLimitMiddleware để bảo vệ endpoint nhạy cảm cấp vé SSE stream khỏi brute-force / DoS tràn bộ nhớ cache
router.post(
  "/stream-ticket",
  streamTicketRateLimitMiddleware,
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  controller.createStreamTicket,
);
router.get(
  "/stream",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  controller.stream,
);

// ─────────────────────────────────────────────
// Alert Routing Rules (Phase 4 / R2)
// ─────────────────────────────────────────────
router.get(
  "/routing-rules",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  validate(listAlertRoutingRulesSchema, "query"),
  controller.listRoutingRules,
);
router.post(
  "/routing-rules",
  requireAnyPermission(
    PERMISSIONS.NOTIFICATION_UPDATE,
    PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE,
  ),
  validate(createAlertRoutingRuleSchema),
  controller.createRoutingRule,
);
router.put(
  "/routing-rules/:id",
  requireAnyPermission(
    PERMISSIONS.NOTIFICATION_UPDATE,
    PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE,
  ),
  validate(routingRuleIdParamSchema, "params"),
  validate(updateAlertRoutingRuleSchema),
  controller.updateRoutingRule,
);
router.delete(
  "/routing-rules/:id",
  requireAnyPermission(
    PERMISSIONS.NOTIFICATION_UPDATE,
    PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE,
  ),
  validate(routingRuleIdParamSchema, "params"),
  controller.deleteRoutingRule,
);

// ─────────────────────────────────────────────
// User Notifications Inbox & Actions
// ─────────────────────────────────────────────
router.get(
  "/",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  validate(listNotificationsSchema, "query"),
  controller.list,
);
router.get(
  "/unread-count",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  controller.unreadCount,
);
router.patch(
  "/read-all",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  controller.markAllAsRead,
);
router.patch(
  "/archive-read",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  controller.archiveAllRead,
);
router.patch(
  "/:id/read",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  validate(notificationIdParamSchema, "params"),
  controller.markAsRead,
);
router.patch(
  "/:id/archive",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  validate(notificationIdParamSchema, "params"),
  controller.archive,
);
router.patch(
  "/:id/unarchive",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  validate(notificationIdParamSchema, "params"),
  controller.unarchive,
);
router.delete(
  "/:id",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  validate(notificationIdParamSchema, "params"),
  controller.delete,
);

// ─────────────────────────────────────────────
// User Notification Preferences
// ─────────────────────────────────────────────
router.get(
  "/preferences",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  controller.getPreferences,
);
router.put(
  "/preferences",
  requirePermission(PERMISSIONS.NOTIFICATION_READ),
  validate(updateNotificationPreferenceSchema),
  controller.updatePreference,
);

// ─────────────────────────────────────────────
// PPE Incident Notification Dispatch (BE-08)
// ─────────────────────────────────────────────
router.post(
  "/trigger-incident",
  requireAnyPermission(
    PERMISSIONS.PPE_INCIDENT_UPDATE,
    PERMISSIONS.PPE_INCIDENT_MANAGE,
    PERMISSIONS.NOTIFICATION_CREATE,
  ),
  validate(dispatchIncidentNotificationSchema),
  controller.dispatchIncidentNotification,
);

// ─────────────────────────────────────────────
// Direct / Admin Broadcast & Send
// ─────────────────────────────────────────────
router.post(
  "/send",
  requirePermission(PERMISSIONS.NOTIFICATION_CREATE),
  validate(sendNotificationSchema),
  controller.send,
);
router.post(
  "/broadcast",
  requirePermission(PERMISSIONS.NOTIFICATION_CREATE),
  validate(broadcastNotificationSchema),
  controller.broadcast,
);

// ─────────────────────────────────────────────
// Email Logs (Administrative Operational Support)
// ─────────────────────────────────────────────
router.get(
  "/emails",
  requireAnyPermission(
    PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE,
    PERMISSIONS.NOTIFICATION_UPDATE,
  ),
  validate(listEmailsSchema, "query"),
  controller.listEmails,
);
router.post(
  "/emails/:id/retry",
  requireAnyPermission(
    PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE,
    PERMISSIONS.NOTIFICATION_UPDATE,
  ),
  validate(emailIdParamSchema, "params"),
  controller.retryEmail,
);

// ─────────────────────────────────────────────
// Notification Templates Management
// ─────────────────────────────────────────────
router.get(
  "/templates",
  requirePermission(PERMISSIONS.NOTIFICATION_TEMPLATE_READ),
  validate(listNotificationTemplatesSchema, "query"),
  controller.listTemplates,
);
router.get(
  "/templates/:code",
  requirePermission(PERMISSIONS.NOTIFICATION_TEMPLATE_READ),
  validate(templateCodeParamSchema, "params"),
  controller.getTemplateByCode,
);
router.post(
  "/templates",
  requirePermission(PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE),
  validate(createNotificationTemplateSchema),
  controller.createTemplate,
);
router.put(
  "/templates/:id",
  requirePermission(PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE),
  validate(templateIdParamSchema, "params"),
  validate(updateNotificationTemplateSchema),
  controller.updateTemplate,
);
router.delete(
  "/templates/:id",
  requirePermission(PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE),
  validate(templateIdParamSchema, "params"),
  controller.deleteTemplate,
);
router.post(
  "/templates/:code/preview",
  requirePermission(PERMISSIONS.NOTIFICATION_TEMPLATE_READ),
  validate(templateCodeParamSchema, "params"),
  validate(previewNotificationTemplateSchema),
  controller.previewTemplate,
);
router.post(
  "/templates/:code/test-send",
  requirePermission(PERMISSIONS.NOTIFICATION_TEMPLATE_MANAGE),
  validate(templateCodeParamSchema, "params"),
  validate(testSendNotificationTemplateSchema),
  controller.testSendTemplate,
);

export default router;
