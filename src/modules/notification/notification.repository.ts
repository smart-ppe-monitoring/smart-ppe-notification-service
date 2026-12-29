import { Prisma as NotificationPrisma } from "@prisma/client-notification";
import {
  notificationPrisma,
  DEFAULT_NOTIFICATION_TRANSACTION_OPTIONS,
} from "../../database/notification.client";
import {
  NOTIFICATION_TYPE,
  NOTIFICATION_STATUS,
  NOTIFICATION_SEVERITY,
  NOTIFICATION_CHANNEL,
  INBOX_NOTIFICATION_CHANNELS,
  NOTIFICATION_TEMPLATE_STATUS,
  EMAIL_STATUS,
  EMAIL_MAX_ATTEMPTS,
  SYSTEM_BROADCAST_USER_ID,
} from "../../common/constants/notification.constant";
import {
  VIETNAM_DATE_REGEX,
  ISO_DATE_REGEX,
} from "../../common/constants/date.constant";
import { getVietnamDayRange } from "../../common/helpers/date.helper";
import {
  calculatePaginationSkip,
  formatPaginationMeta,
} from "../../common/helpers/pagination.helper";
import { isUuid } from "../../common/helpers/uuid.helper";
import { eventBus } from "../../common/services/event-bus.service";
import { EVENT_BUS_CONSTANTS, EVENT_NAMES } from "../../common/constants/event.constant";
import {
  ListNotificationsDto,
  ListEmailsDto,
  ListNotificationTemplatesDto,
  CreateNotificationTemplateDto,
  UpdateNotificationTemplateDto,
  NotificationItemDto,
  ListAlertRoutingRulesDto,
} from "./notification.dto";
import type { AlertRoutingRuleEntity } from "./alert-routing.engine";

export interface ClaimedEmailRecord {
  id: string;
  userId: string | null;
  toEmail: string;
  subject: string;
  templateKey: string;
  templateData: unknown;
  status: string;
  attempts: number;
  lastError: string | null;
  sentAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export class NotificationRepository {
  private readonly db: typeof notificationPrisma;

  constructor(customDb?: any) {
    this.db = customDb || notificationPrisma;
  }

  private parseDateBoundary(value: string, bound: "start" | "end"): Date {
    if (VIETNAM_DATE_REGEX.test(value) || ISO_DATE_REGEX.test(value)) {
      const range = getVietnamDayRange(value);
      return bound === "start" ? range.startOfDay : range.endOfDay;
    }
    return new Date(value);
  }

  // ─────────────────────────────────────────────
  // User Notifications Inbox (ppe_notification_db)
  // ─────────────────────────────────────────────

  async findMany(userId: string, dto: ListNotificationsDto) {
    const {
      isRead,
      status,
      severity,
      channel,
      incidentId,
      type,
      search,
      fromDate,
      toDate,
      archived,
    } = dto;
    const { skip, take, page, limit } = calculatePaginationSkip(dto.page, dto.limit);

    // SEC-41: Loại bỏ các thông báo đã bị soft delete (deletedAt !== null)
    // SEC-38: Tích hợp đầy đủ bộ lọc tìm kiếm search (title, content) và type (ALERT, NOTIFICATION, template code)
    // Issue #2: Lọc chính xác theo userId sở hữu và trạng thái lưu trữ archivedAt
    const andConditions: NotificationPrisma.NotificationWhereInput[] = [
      { userId },
      { deletedAt: null },
      archived === true ? { archivedAt: { not: null } } : { archivedAt: null },
    ];

    if (search) {
      andConditions.push({
        OR: [
          { title: { contains: search, mode: "insensitive" } },
          { content: { contains: search, mode: "insensitive" } },
        ],
      });
    }

    if (type) {
      if (type.toUpperCase() === "ALERT") {
        andConditions.push({
          severity: { in: [NOTIFICATION_SEVERITY.HIGH, NOTIFICATION_SEVERITY.CRITICAL] },
        });
      } else if (type.toUpperCase() === "NOTIFICATION") {
        andConditions.push({
          severity: { in: [NOTIFICATION_SEVERITY.LOW, NOTIFICATION_SEVERITY.NORMAL, NOTIFICATION_SEVERITY.MEDIUM] },
        });
      } else {
        andConditions.push({
          OR: [
            { severity: type },
            { template: { code: type } },
          ],
        });
      }
    }

    const where: NotificationPrisma.NotificationWhereInput = {
      AND: andConditions,
    };

    if (isRead !== undefined) {
      andConditions.push({
        status: isRead
          ? NOTIFICATION_STATUS.READ
          : { not: NOTIFICATION_STATUS.READ },
      });
    }

    if (status) {
      andConditions.push({ status });
    }

    if (severity) {
      where.severity = severity;
    }

    if (channel) {
      where.channel = channel;
    } else {
      where.channel = { in: [...INBOX_NOTIFICATION_CHANNELS] };
    }

    if (incidentId) {
      where.incidentId = incidentId;
    }

    if (fromDate || toDate) {
      where.createdAt = {};
      if (fromDate) {
        where.createdAt.gte = new Date(fromDate);
      }
      if (toDate) {
        where.createdAt.lte = new Date(toDate);
      }
    }

    const [items, total] = await Promise.all([
      this.db.notification.findMany({
        where,
        orderBy: { createdAt: "desc" },
        skip,
        take,
        include: {
          template: {
            select: { id: true, code: true, name: true },
          },
        },
      }),
      this.db.notification.count({ where }),
    ]);

    let siblingDeliveries: Array<{
      incidentId: string | null;
      title: string;
      channel: string;
      createdAt: Date;
    }> = [];

    if (items.length > 0 && !channel) {
      try {
        const pageIncidentIds = Array.from(
          new Set(items.map((i) => i.incidentId).filter((id): id is string => Boolean(id))),
        );
        const pageTitles = Array.from(new Set(items.map((i) => i.title).filter(Boolean)));
        const siblingOr: NotificationPrisma.NotificationWhereInput[] = [];
        if (pageIncidentIds.length > 0) {
          siblingOr.push({ incidentId: { in: pageIncidentIds } });
        }
        if (pageTitles.length > 0) {
          siblingOr.push({ incidentId: null, title: { in: pageTitles } });
        }

        if (siblingOr.length > 0) {
          const rows = await this.db.notification.findMany({
            where: {
              userId,
              deletedAt: null,
              channel: { notIn: [...INBOX_NOTIFICATION_CHANNELS] },
              OR: siblingOr,
            },
            select: {
              incidentId: true,
              title: true,
              channel: true,
              createdAt: true,
            },
          });
          if (Array.isArray(rows)) {
            siblingDeliveries = rows;
          }
        }
      } catch {
        siblingDeliveries = [];
      }
    }

    const formattedItems: NotificationItemDto[] = items.map((item) => {
      const channels = new Set<string>([item.channel]);
      if (!channel && siblingDeliveries.length > 0) {
        const itemTime = new Date(item.createdAt).getTime();
        for (const sib of siblingDeliveries) {
          if (item.incidentId) {
            if (sib.incidentId === item.incidentId && sib.title === item.title) {
              channels.add(sib.channel);
            }
          } else if (
            sib.incidentId === null &&
            sib.title === item.title &&
            Math.abs(new Date(sib.createdAt).getTime() - itemTime) <= 60_000
          ) {
            channels.add(sib.channel);
          }
        }
      }

      return {
        id: item.id,
        userId: item.userId,
        incidentId: item.incidentId,
        templateId: item.templateId,
        channel: item.channel,
        title: item.title,
        content: item.content,
        severity: item.severity,
        status: item.status,
        sentAt: item.sentAt,
        readAt: item.readAt,
        archivedAt: (item as any).archivedAt ?? null,
        createdAt: item.createdAt,
        isRead: item.status === NOTIFICATION_STATUS.READ || Boolean(item.readAt),
        deliveredChannels: Array.from(channels),
        priority: item.severity,
        type:
          item.severity === NOTIFICATION_SEVERITY.CRITICAL ||
          item.severity === NOTIFICATION_SEVERITY.HIGH
            ? NOTIFICATION_TYPE.ALERT
            : NOTIFICATION_TYPE.INFO,
      };
    });

    return [formattedItems, total, formatPaginationMeta(page, limit, total)] as const;
  }

  async countUnread(userId: string): Promise<number> {
    return this.db.notification.count({
      where: {
        userId,
        deletedAt: null,
        archivedAt: null,
        channel: { in: [...INBOX_NOTIFICATION_CHANNELS] },
        status: { in: [NOTIFICATION_STATUS.SENT, "DELIVERED"] },
      },
    });
  }

  async findOne(id: string, userId?: string) {
    const where: NotificationPrisma.NotificationWhereInput = { id, deletedAt: null };
    if (userId) {
      where.userId = userId;
    }
    return this.db.notification.findFirst({
      where,
      include: {
        template: true,
        logs: {
          orderBy: { createdAt: "desc" },
          take: 5,
        },
      },
    });
  }

  async markAsRead(id: string, userId: string) {
    return this.db.notification.updateMany({
      where: {
        id,
        userId,
        deletedAt: null,
        status: { in: [NOTIFICATION_STATUS.SENT, "DELIVERED"] },
      },
      data: {
        status: NOTIFICATION_STATUS.READ,
        readAt: new Date(),
      },
    });
  }

  // SEC-40: Chỉ chuyển trạng thái SENT / DELIVERED sang READ; không ghi đè trạng thái FAILED và PENDING
  async markAllAsRead(userId: string) {
    return this.db.notification.updateMany({
      where: {
        userId,
        deletedAt: null,
        archivedAt: null,
        channel: { in: [...INBOX_NOTIFICATION_CHANNELS] },
        status: { in: [NOTIFICATION_STATUS.SENT, "DELIVERED"] },
      },
      data: {
        status: NOTIFICATION_STATUS.READ,
        readAt: new Date(),
      },
    });
  }

  async archive(id: string, userId: string) {
    return this.db.notification.updateMany({
      where: { id, userId, deletedAt: null },
      data: {
        archivedAt: new Date(),
      },
    });
  }

  async unarchive(id: string, userId: string) {
    return this.db.notification.updateMany({
      where: { id, userId, deletedAt: null },
      data: {
        archivedAt: null,
      },
    });
  }

  async archiveAllRead(userId: string) {
    return this.db.notification.updateMany({
      where: {
        userId,
        deletedAt: null,
        archivedAt: null,
        channel: { in: [...INBOX_NOTIFICATION_CHANNELS] },
        status: NOTIFICATION_STATUS.READ,
      },
      data: {
        archivedAt: new Date(),
      },
    });
  }

  // SEC-41: Áp dụng Soft Delete để bảo tồn dữ liệu và ngăn chặn việc xóa lan truyền (Cascade Delete) làm mất nhật ký phân phát
  async delete(id: string, userId: string) {
    return this.db.notification.updateMany({
      where: { id, userId, deletedAt: null },
      data: {
        deletedAt: new Date(),
      },
    });
  }

  async createSingleNotification(data: {
    userId: string;
    incidentId?: string | null;
    templateId?: string | null;
    channel?: string;
    title: string;
    content: string;
    severity?: string;
    status?: string;
    sentAt?: Date | null;
  }) {
    if (!data.userId || !isUuid(data.userId)) {
      return null;
    }

    return this.db.notification.create({
      data: {
        userId: data.userId,
        incidentId: data.incidentId || null,
        templateId: data.templateId || null,
        channel: data.channel || NOTIFICATION_CHANNEL.IN_APP,
        title: data.title,
        content: data.content,
        severity: data.severity || NOTIFICATION_SEVERITY.NORMAL,
        status: data.status || NOTIFICATION_STATUS.SENT,
        sentAt:
          data.sentAt !== undefined
            ? data.sentAt
            : data.status === NOTIFICATION_STATUS.FAILED ||
                data.status === NOTIFICATION_STATUS.PENDING
              ? null
              : new Date(),
      },
    });
  }

  async createManyNotifications(
    dataList: Array<{
      userId: string;
      incidentId?: string | null;
      templateId?: string | null;
      channel: string;
      title: string;
      content: string;
      severity?: string;
      status?: string;
      sentAt?: Date | null;
    }>,
  ) {
    const validData = dataList
      .filter((d) => d.userId && isUuid(d.userId))
      .map((d) => ({
        userId: d.userId,
        incidentId: d.incidentId || null,
        templateId: d.templateId || null,
        channel: d.channel || NOTIFICATION_CHANNEL.IN_APP,
        title: d.title,
        content: d.content,
        severity: d.severity || NOTIFICATION_SEVERITY.NORMAL,
        status: d.status || NOTIFICATION_STATUS.SENT,
        sentAt:
          d.sentAt !== undefined
            ? d.sentAt
            : d.status === NOTIFICATION_STATUS.FAILED ||
                d.status === NOTIFICATION_STATUS.PENDING
              ? null
              : new Date(),
      }));

    if (validData.length === 0) return { count: 0 };

    return this.db.notification.createMany({
      data: validData,
    });
  }

  async updateIncidentNotificationStatus(
    incidentId: string,
    userId: string,
    channel: string,
    status: string,
  ): Promise<void> {
    if (!incidentId || !isUuid(incidentId) || !userId || !isUuid(userId)) {
      return;
    }

    await this.db.notification.updateMany({
      where: {
        incidentId,
        userId,
        channel,
        status: NOTIFICATION_STATUS.PENDING,
      },
      data: {
        status,
        ...(status === NOTIFICATION_STATUS.SENT ? { sentAt: new Date() } : {}),
      },
    });
  }

  /**
   * Truy vấn danh sách các User ID duy nhất đã từng có tương tác trong hệ thống
   * phục vụ lưu trữ thông báo phát thanh (Broadcast Persistence - SEC-15).
   */
  async findDistinctUserIds(): Promise<string[]> {
    const userSet = new Set<string>();
    const batchSize = 1000;

    const collectDistinctFrom = async (
      queryBatch: (cursor?: string) => Promise<Array<{ userId: string }>>,
    ) => {
      let cursor: string | undefined;
      for (;;) {
        const rows = await queryBatch(cursor);
        if (!Array.isArray(rows) || rows.length === 0) break;
        for (const row of rows) {
          if (
            row.userId &&
            isUuid(row.userId) &&
            row.userId !== SYSTEM_BROADCAST_USER_ID
          ) {
            userSet.add(row.userId);
          }
        }
        const lastUserId = rows[rows.length - 1]?.userId;
        if (rows.length < batchSize || !lastUserId || lastUserId === cursor) {
          break;
        }
        cursor = lastUserId;
      }
    };

    const tasks: Array<Promise<void>> = [
      collectDistinctFrom((cursor) =>
        this.db.notificationPreference.findMany({
          ...(cursor ? { where: { userId: { gt: cursor } } } : {}),
          select: { userId: true },
          distinct: ["userId"],
          orderBy: { userId: "asc" },
          take: batchSize,
        }),
      ),
      collectDistinctFrom((cursor) =>
        this.db.notification.findMany({
          ...(cursor ? { where: { userId: { gt: cursor } } } : {}),
          select: { userId: true },
          distinct: ["userId"],
          orderBy: { userId: "asc" },
          take: batchSize,
        }),
      ),
    ];

    if ((this.db as any).userZaloBinding?.findMany) {
      tasks.push(
        collectDistinctFrom((cursor) =>
          (this.db as any).userZaloBinding.findMany({
            ...(cursor ? { where: { userId: { gt: cursor } } } : {}),
            select: { userId: true },
            distinct: ["userId"],
            orderBy: { userId: "asc" },
            take: batchSize,
          }),
        ),
      );
    }

    await Promise.all(tasks);

    return Array.from(userSet);
  }

  // ─────────────────────────────────────────────
  // User Notification Preferences
  // ─────────────────────────────────────────────

  async findUserPreferences(userId: string) {
    return this.db.notificationPreference.findMany({
      where: { userId },
    });
  }

  async findPreferencesByUserIds(userIds: string[]) {
    if (userIds.length === 0) return [];
    return this.db.notificationPreference.findMany({
      where: { userId: { in: userIds } },
    });
  }

  async findUserPreferenceForChannel(userId: string, channel: string) {
    return this.db.notificationPreference.findUnique({
      where: {
        userId_channel: {
          userId,
          channel,
        },
      },
    });
  }

  async upsertPreference(
    userId: string,
    channel: string,
    enabled: boolean,
    severityThreshold: string = NOTIFICATION_SEVERITY.LOW,
  ) {
    return this.db.notificationPreference.upsert({
      where: {
        userId_channel: {
          userId,
          channel,
        },
      },
      create: {
        userId,
        channel,
        enabled,
        severityThreshold,
      },
      update: {
        enabled,
        severityThreshold,
      },
    });
  }

  // ─────────────────────────────────────────────
  // Notification Templates (ppe_notification_db)
  // ─────────────────────────────────────────────

  async findTemplateByCode(code: string) {
    return this.db.notificationTemplate.findUnique({
      where: { code },
    });
  }

  async findTemplateById(id: string) {
    return this.db.notificationTemplate.findUnique({
      where: { id },
    });
  }

  async findTemplates(dto: ListNotificationTemplatesDto) {
    const { skip, take, page, limit } = calculatePaginationSkip(dto.page, dto.limit);
    const where: NotificationPrisma.NotificationTemplateWhereInput = {};

    if (dto.channel) {
      where.channel = dto.channel;
    }
    if (dto.status) {
      where.status = dto.status;
    } else if (dto.isActive !== undefined) {
      where.status = dto.isActive
        ? NOTIFICATION_TEMPLATE_STATUS.ACTIVE
        : NOTIFICATION_TEMPLATE_STATUS.INACTIVE;
    }
    if (dto.search) {
      where.OR = [
        { code: { contains: dto.search, mode: "insensitive" } },
        { name: { contains: dto.search, mode: "insensitive" } },
      ];
    }

    const [items, total] = await Promise.all([
      this.db.notificationTemplate.findMany({
        where,
        orderBy: { createdAt: "desc" },
        skip,
        take,
      }),
      this.db.notificationTemplate.count({ where }),
    ]);

    return {
      data: items,
      meta: formatPaginationMeta(page, limit, total),
    };
  }

  async createTemplate(data: CreateNotificationTemplateDto) {
    return this.db.notificationTemplate.create({
      data: {
        code: data.code,
        name: data.name,
        channel: data.channel || (data.channels?.[0] as string) || NOTIFICATION_CHANNEL.IN_APP,
        subjectTemplate: data.subjectTemplate || data.subject || null,
        contentTemplate: data.contentTemplate || data.content || "",
        status:
          data.status ||
          (data.isActive === false
            ? NOTIFICATION_TEMPLATE_STATUS.INACTIVE
            : NOTIFICATION_TEMPLATE_STATUS.ACTIVE),
      },
    });
  }

  async updateTemplate(id: string, data: UpdateNotificationTemplateDto) {
    const resolvedChannel = data.channel || (data.channels?.[0] as string | undefined);
    const resolvedSubject =
      data.subjectTemplate !== undefined ? data.subjectTemplate : data.subject;
    const resolvedContent = data.contentTemplate || data.content;
    const resolvedStatus =
      data.status ||
      (data.isActive !== undefined
        ? data.isActive
          ? NOTIFICATION_TEMPLATE_STATUS.ACTIVE
          : NOTIFICATION_TEMPLATE_STATUS.INACTIVE
        : undefined);

    return this.db.notificationTemplate.update({
      where: { id },
      data: {
        ...(data.name && { name: data.name }),
        ...(resolvedChannel && { channel: resolvedChannel }),
        ...(resolvedSubject !== undefined && {
          subjectTemplate: resolvedSubject,
        }),
        ...(resolvedContent && { contentTemplate: resolvedContent }),
        ...(resolvedStatus && { status: resolvedStatus }),
      },
    });
  }

  async deleteTemplate(id: string) {
    return this.db.notificationTemplate.delete({
      where: { id },
    });
  }

  // ─────────────────────────────────────────────
  // Alert Routing Rules (ppe_notification_db)
  // ─────────────────────────────────────────────

  async findActiveRoutingRulesForDispatch(params: {
    siteId?: string;
    zoneId?: string;
    userIds?: string[];
  }): Promise<AlertRoutingRuleEntity[]> {
    const model = (this.db as any).alertRoutingRule;
    if (!model || typeof model.findMany !== "function") {
      return [];
    }

    const andConditions: Record<string, unknown>[] = [{ isActive: true }];
    if (params.siteId) {
      andConditions.push({
        OR: [{ siteId: null }, { siteId: params.siteId }],
      });
    } else {
      andConditions.push({ siteId: null });
    }

    if (params.zoneId) {
      andConditions.push({
        OR: [{ zoneId: null }, { zoneId: params.zoneId }],
      });
    } else {
      andConditions.push({ zoneId: null });
    }

    if (Array.isArray(params.userIds) && params.userIds.length > 0) {
      andConditions.push({
        OR: [{ userId: null }, { userId: { in: params.userIds } }],
      });
    } else {
      andConditions.push({ userId: null });
    }

    return model.findMany({
      where: { AND: andConditions },
      orderBy: [{ priority: "desc" }, { createdAt: "desc" }],
    });
  }

  async findRoutingRules(
    dto: ListAlertRoutingRulesDto,
    options?: { enforcedUserId?: string; allowedSiteIds?: string[] },
  ) {
    const { skip, take, page, limit } = calculatePaginationSkip(
      dto.page,
      dto.limit,
    );
    const where: Record<string, unknown> = {};

    if (options?.enforcedUserId) {
      where.userId = options.enforcedUserId;
    } else if (dto.userId !== undefined) {
      where.userId = dto.userId === "null" ? null : dto.userId;
    }

    if (dto.siteId) {
      where.siteId = dto.siteId;
    } else if (
      options?.allowedSiteIds &&
      options.allowedSiteIds.length > 0
    ) {
      where.OR = [
        { siteId: null },
        { siteId: { in: options.allowedSiteIds } },
      ];
    }

    if (dto.zoneId) where.zoneId = dto.zoneId;
    if (dto.ruleCategory) where.ruleCategory = dto.ruleCategory;
    if (dto.violationCode) where.violationCode = dto.violationCode;
    if (dto.isActive !== undefined) where.isActive = dto.isActive;

    const model = (this.db as any).alertRoutingRule;
    const [items, total] = await Promise.all([
      model.findMany({
        where,
        orderBy: [{ priority: "desc" }, { createdAt: "desc" }],
        skip,
        take,
      }),
      model.count({ where }),
    ]);

    return {
      items: items as AlertRoutingRuleEntity[],
      total: total as number,
      meta: formatPaginationMeta(page, limit, total),
    };
  }

  async findRoutingRuleById(
    id: string,
  ): Promise<AlertRoutingRuleEntity | null> {
    return (this.db as any).alertRoutingRule.findUnique({
      where: { id },
    });
  }

  async createRoutingRule(data: {
    name: string;
    description?: string | null;
    userId?: string | null;
    siteId?: string | null;
    zoneId?: string | null;
    ruleCategory?: string | null;
    violationCode?: string | null;
    minSeverity: string;
    channels: string[];
    schedules: unknown[];
    webhookUrl?: string | null;
    webhookSecretEncrypted?: string | null;
    isActive: boolean;
    priority: number;
    createdBy?: string | null;
  }): Promise<AlertRoutingRuleEntity> {
    return (this.db as any).alertRoutingRule.create({ data });
  }

  async updateRoutingRule(
    id: string,
    data: Partial<{
      name: string;
      description: string | null;
      userId: string | null;
      siteId: string | null;
      zoneId: string | null;
      ruleCategory: string | null;
      violationCode: string | null;
      minSeverity: string;
      channels: string[];
      schedules: unknown[];
      webhookUrl: string | null;
      webhookSecretEncrypted: string | null;
      isActive: boolean;
      priority: number;
    }>,
  ): Promise<AlertRoutingRuleEntity> {
    return (this.db as any).alertRoutingRule.update({
      where: { id },
      data,
    });
  }

  async deleteRoutingRule(id: string): Promise<void> {
    await (this.db as any).alertRoutingRule.delete({
      where: { id },
    });
  }

  // ─────────────────────────────────────────────
  // Notification Logs
  // ─────────────────────────────────────────────

  async logNotificationAttempt(
    notificationId: string,
    status: string,
    attempt: number = 1,
    errorMessage?: string | null,
  ) {
    return this.db.notificationLog.create({
      data: {
        notificationId,
        status,
        attempt,
        errorMessage: errorMessage || null,
        sentAt: status === NOTIFICATION_STATUS.SENT ? new Date() : null,
      },
    });
  }

  // ─────────────────────────────────────────────
  // Email Worker Support (notificationPrisma)
  // ─────────────────────────────────────────────

  async claimPendingEmails(batchSize = 20): Promise<ClaimedEmailRecord[]> {
    return this.db.$queryRaw<ClaimedEmailRecord[]>`
      UPDATE email_notifications
      SET status = ${EMAIL_STATUS.PROCESSING}, updated_at = NOW()
      WHERE id IN (
        SELECT id FROM email_notifications
        WHERE (
          (
            status = ${EMAIL_STATUS.PENDING}
            AND (
              attempts = 0
              OR updated_at <= NOW() - (
                CASE
                  WHEN attempts = 1 THEN INTERVAL '30 seconds'
                  WHEN attempts = 2 THEN INTERVAL '120 seconds'
                  ELSE INTERVAL '300 seconds'
                END
              )
            )
          )
          OR (status = ${EMAIL_STATUS.PROCESSING} AND updated_at < NOW() - INTERVAL '15 minutes')
        )
        AND attempts < ${EMAIL_MAX_ATTEMPTS}
        ORDER BY created_at ASC
        LIMIT ${batchSize}
        FOR UPDATE SKIP LOCKED
      )
      RETURNING
        id,
        user_id AS "userId",
        to_email AS "toEmail",
        subject,
        template_key AS "templateKey",
        template_data AS "templateData",
        status,
        attempts,
        last_error AS "lastError",
        sent_at AS "sentAt",
        created_at AS "createdAt",
        updated_at AS "updatedAt"
    `;
  }

  async updateEmailStatus(
    id: string,
    data: {
      status: string;
      attempts?: number;
      lastError?: string | null;
      sentAt?: Date | null;
    },
  ) {
    return (this.db as any).emailNotification.update({
      where: { id },
      data: {
        status: data.status,
        ...(data.attempts !== undefined && { attempts: data.attempts }),
        ...(data.lastError !== undefined && { lastError: data.lastError }),
        ...(data.sentAt !== undefined && { sentAt: data.sentAt }),
      },
    });
  }

  async findEmailById(id: string) {
    return (this.db as any).emailNotification.findUnique({
      where: { id },
    });
  }

  async findEmails(dto: ListEmailsDto) {
    const { skip, take, page, limit } = calculatePaginationSkip(dto.page, dto.limit);
    const where: any = {};
    if (dto.status) where.status = dto.status;
    if (dto.toEmail) where.toEmail = { contains: dto.toEmail, mode: "insensitive" };
    if (dto.userId) where.userId = dto.userId;
    if (dto.fromDate || dto.toDate) {
      where.createdAt = {};
      if (dto.fromDate) {
        where.createdAt.gte = this.parseDateBoundary(dto.fromDate, "start");
      }
      if (dto.toDate) {
        where.createdAt.lte = this.parseDateBoundary(dto.toDate, "end");
      }
    }

    const [items, total] = await Promise.all([
      (this.db as any).emailNotification.findMany({
        where,
        orderBy: { createdAt: "desc" },
        skip,
        take,
      }),
      (this.db as any).emailNotification.count({ where }),
    ]);

    return {
      data: items as ClaimedEmailRecord[],
      meta: formatPaginationMeta(page, limit, total),
    };
  }

  async resetEmailForRetry(id: string): Promise<boolean> {
    const result = await (this.db as any).emailNotification.updateMany({
      where: {
        id,
        status: EMAIL_STATUS.FAILED,
      },
      data: {
        status: EMAIL_STATUS.PENDING,
        attempts: 0,
        lastError: null,
      },
    });
    return result.count > 0;
  }

  async createAuditLog(params: {
    actorId?: string;
    action: string;
    targetType: string;
    targetId?: string;
    details?: Record<string, unknown>;
    ipAddress?: string;
    userAgent?: string;
  }) {
    if (!params.actorId || !isUuid(params.actorId)) return null;

    try {
      await eventBus.publish(
        EVENT_NAMES.AUDIT_ACTION_CREATED,
        {
          userId: params.actorId,
          action: params.action,
          targetType: params.targetType,
          targetId: params.targetId || null,
          details: params.details || {},
          ipAddress: params.ipAddress,
          userAgent: params.userAgent,
          timestamp: new Date().toISOString(),
        },
        { useOutbox: false, queueName: EVENT_BUS_CONSTANTS.IDENTITY_QUEUE_NAME },
      );
    } catch (err: any) {
      console.warn(`[AuditLog] Failed to publish audit event:`, err?.message || err);
    }

    console.log(`[AuditLog] ${params.action} on ${params.targetType}:${params.targetId}`);
    return {
      actorId: params.actorId,
      action: params.action,
      targetType: params.targetType,
      targetId: params.targetId,
      timestamp: new Date(),
    };
  }
}

export const notificationRepository = new NotificationRepository();
