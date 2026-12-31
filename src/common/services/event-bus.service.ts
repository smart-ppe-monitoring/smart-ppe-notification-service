import { Queue, QueueOptions } from "bullmq";
import IORedis from "ioredis";
import { uuidv7 } from "uuidv7";
import {
  extractTraceIdFromPayload,
  getTraceId,
  runWithTraceContext,
} from "../helpers/trace-context.helper";
import { Prisma } from "@prisma/client-notification";
import { envConfig } from "../../config/env.config";
import { encryptSecret, decryptSecret } from "../helpers/crypto.helper";
import { isAutomatedTestRuntime } from "../helpers/runtime.helper";
import {
  EVENT_NAMES,
  EVENT_BUS_CONSTANTS,
  EventName,
} from "../constants/event.constant";
import {
  EventEnvelope,
  EventHandler,
  EventPayloadMap,
} from "../types/event.type";
import {
  outboxRepository,
  OutboxRepository,
} from "../repositories/outbox.repository";

export interface PublishEventOptions {
  aggregateId?: string | null;
  traceId?: string;
  tx?: any;
  useOutbox?: boolean;
  queueName?: string;
}

export interface DlqRecord {
  envelope: EventEnvelope;
  error: string;
  failedAt: number;
  attempts: number;
}

const isTestEnv = isAutomatedTestRuntime();

export class EventBusService {
  private queue?: Queue<EventEnvelope>;
  private notificationQueue?: Queue<EventEnvelope>;
  private identityQueue?: Queue<EventEnvelope>;
  private dlqQueue?: Queue<DlqRecord>;
  private redisConnection?: IORedis;
  private isRedisAvailable = false;
  private handlers = new Map<string, Set<EventHandler>>();
  private readonly notificationEventNames = new Set<string>([
    EVENT_NAMES.AUTH_USER_REGISTERED,
    EVENT_NAMES.AUTH_VERIFICATION_REQUESTED,
    EVENT_NAMES.AUTH_PASSWORD_RESET_REQUESTED,
    EVENT_NAMES.AUTH_NEW_DEVICE_DETECTED,
    EVENT_NAMES.AUTH_DEACTIVATION_REQUESTED,
    EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
    EVENT_NAMES.PPE_VIOLATION_DETECTED,
    EVENT_NAMES.PPE_INCIDENT_CREATED,
    EVENT_NAMES.PPE_INCIDENT_ASSIGNED,
    EVENT_NAMES.PPE_INCIDENT_RESOLVED,
    EVENT_NAMES.PPE_CAMERA_STATUS_CHANGED,
    EVENT_NAMES.PPE_SITE_ALERT_TRIGGERED,
  ]);
  private processedEventIds = new Map<string, number>(); // ID -> expiresAt
  private dlqEvents: DlqRecord[] = []; // In-memory DLQ store
  private inMemoryQueue: Array<{
    id: string;
    envelope: EventEnvelope;
    attempts: number;
  }> = [];
  private outboxRepo: OutboxRepository;
  private isProcessingInMemory = false;

  constructor(outboxRepo?: OutboxRepository) {
    this.outboxRepo = outboxRepo || outboxRepository;

    if (!isTestEnv && envConfig.redis.enabled) {
      this.initRedis();
    }
  }

  private initRedis(): void {
    try {
      this.redisConnection = new IORedis({
        host: envConfig.redis.host,
        port: envConfig.redis.port,
        password: envConfig.redis.password,
        maxRetriesPerRequest: null,
        enableReadyCheck: false,
        lazyConnect: true,
        retryStrategy: (times) => {
          return Math.min(times * 200, 3000);
        },
      });

      this.redisConnection.on("ready", () => {
        this.isRedisAvailable = true;
      });

      this.redisConnection.on("close", () => {
        this.isRedisAvailable = false;
      });

      this.redisConnection.on("end", () => {
        this.isRedisAvailable = false;
      });

      this.redisConnection.on("error", () => {
        this.isRedisAvailable = false;
      });

      this.redisConnection.connect().catch(() => {
        this.isRedisAvailable = false;
      });

      const queueOptions: QueueOptions = {
        connection: this.redisConnection,
        defaultJobOptions: {
          attempts: EVENT_BUS_CONSTANTS.DEFAULT_MAX_ATTEMPTS,
          backoff: {
            type: "exponential",
            delay: EVENT_BUS_CONSTANTS.DEFAULT_BACKOFF_DELAY_MS,
          },
          removeOnComplete: true,
          removeOnFail: { count: 100 },
        },
      };

      this.queue = new Queue<EventEnvelope>(
        EVENT_BUS_CONSTANTS.DEFAULT_QUEUE_NAME,
        queueOptions,
      );

      this.notificationQueue = new Queue<EventEnvelope>(
        EVENT_BUS_CONSTANTS.NOTIFICATION_QUEUE_NAME,
        queueOptions,
      );

      this.identityQueue = new Queue<EventEnvelope>(
        EVENT_BUS_CONSTANTS.IDENTITY_QUEUE_NAME,
        queueOptions,
      );

      this.dlqQueue = new Queue<DlqRecord>(
        EVENT_BUS_CONSTANTS.DLQ_QUEUE_NAME,
        queueOptions,
      );
    } catch {
      this.isRedisAvailable = false;
    }
  }

  /**
   * Đăng ký bên lắng nghe sự kiện (Consumer / Subscriber)
   */
  public subscribe<K extends EventName>(
    eventName: K,
    handler: EventHandler<EventPayloadMap[K]>,
  ): () => void {
    if (!this.handlers.has(eventName)) {
      this.handlers.set(eventName, new Set());
    }
    this.handlers.get(eventName)!.add(handler as EventHandler);

    return () => {
      this.handlers.get(eventName)?.delete(handler as EventHandler);
    };
  }

  /**
   * Xuất bản sự kiện (Publisher).
   * Tự động áp dụng Transactional Outbox Pattern:
   * Nếu có `options.tx`, sự kiện được ghi vào bảng outbox_events trong transaction đó
   * và sẽ được Outbox Relay chuyển tiếp khi transaction commit.
   */
  public async publish<K extends EventName>(
    eventName: K,
    payload: EventPayloadMap[K],
    options?: PublishEventOptions,
  ): Promise<EventEnvelope<EventPayloadMap[K]>> {
    const envelope: EventEnvelope<EventPayloadMap[K]> = {
      id: uuidv7(),
      name: eventName,
      payload,
      aggregateId: options?.aggregateId ?? null,
      timestamp: Date.now(),
      traceId: options?.traceId ?? getTraceId(),
      source: "notification-service",
    };

    const useOutbox = options?.useOutbox ?? true;

    // 1. Transactional Outbox: Ghi vào CSDL trước
    if (useOutbox) {
      try {
        const payloadToSave = this.encryptSensitivePayloadFields(payload);

        const outboxRecord = await this.outboxRepo.create(
          {
            eventType: eventName,
            payload: payloadToSave as unknown as Prisma.InputJsonValue,
            aggregateId: options?.aggregateId ?? null,
          },
          options?.tx,
        );

        envelope.id = outboxRecord.id;

        // Nếu là interactive transaction (options.tx), dừng tại đây — chờ commit để relay sau
        if (options?.tx) {
          return envelope;
        }

        // Nếu không nằm trong transaction mở, tiếp tục dispatch và chỉ mark published khi đã đẩy durable vào Redis BullMQ
        const enqueued = await this.enqueueEnvelope(envelope, {
          explicitQueueName: options?.queueName,
        });
        if (enqueued) {
          await this.outboxRepo.markPublished(outboxRecord.id).catch(() => {});
        }
        return envelope;
      } catch (err: any) {
        if (options?.tx) {
          throw err;
        }
        console.warn(
          "[EventBus] Failed to write outbox record, fallback direct dispatch:",
          err?.message,
        );
      }
    }

    // 2. Dispatch trực tiếp vào queue
    await this.enqueueEnvelope(envelope, {
      explicitQueueName: options?.queueName,
    });
    return envelope;
  }

  /**
   * Đẩy envelope vào hàng đợi BullMQ hoặc in-memory
   * @returns true nếu đã đẩy bền vững vào Redis BullMQ; false nếu fallback về in-memory hoặc không thể enqueue
   */
  private async enqueueEnvelope(
    envelope: EventEnvelope,
    options?: { explicitQueueName?: string; skipInMemoryFallback?: boolean },
  ): Promise<boolean> {
    const explicitQueueName = options?.explicitQueueName;
    if (this.isRedisAvailable) {
      try {
        if (
          (explicitQueueName === EVENT_BUS_CONSTANTS.IDENTITY_QUEUE_NAME ||
            envelope.name === EVENT_NAMES.AUDIT_ACTION_CREATED) &&
          this.identityQueue
        ) {
          await this.identityQueue.add(envelope.name, envelope, {
            jobId: envelope.id,
          });
          return true;
        }

        if (
          envConfig.notification.standalone &&
          this.notificationEventNames.has(envelope.name) &&
          this.notificationQueue
        ) {
          await this.notificationQueue.add(envelope.name, envelope, {
            jobId: envelope.id,
          });
          return true;
        }

        if (this.queue) {
          await this.queue.add(envelope.name, envelope, {
            jobId: envelope.id,
          });
          return true;
        }
      } catch {
        // Fallback in-memory bên dưới nếu được phép
      }
    }

    if (options?.skipInMemoryFallback) {
      return false;
    }

    // In-memory queue fallback (chỉ dùng nội bộ process khi Redis tạm offline)
    if (this.inMemoryQueue.length >= 5000) {
      this.inMemoryQueue.shift();
    }
    this.inMemoryQueue.push({
      id: envelope.id,
      envelope,
      attempts: 0,
    });

    this.triggerInMemoryProcessing();
    return false;
  }

  private triggerInMemoryProcessing(): void {
    if (this.isProcessingInMemory) return;
    this.isProcessingInMemory = true;

    setImmediate(async () => {
      try {
        while (this.inMemoryQueue.length > 0) {
          const item = this.inMemoryQueue.shift();
          if (!item) break;

          try {
            await this.dispatchDirectly(item.envelope);
          } catch (err: any) {
            item.attempts++;
            if (item.attempts >= EVENT_BUS_CONSTANTS.DEFAULT_MAX_ATTEMPTS) {
              await this.moveToDlq(
                item.envelope,
                err?.message || String(err),
                item.attempts,
              );
            } else {
              // Retry with exponential backoff delay
              await new Promise((r) =>
                setTimeout(r, Math.min(50 * Math.pow(2, item.attempts), 500)),
              );
              this.inMemoryQueue.push(item);
            }
          }
        }
      } finally {
        this.isProcessingInMemory = false;
      }
    });
  }

  /**
   * Xử lý sự kiện trực tiếp tới các consumers kèm bảo vệ Idempotent Consumer
   */
  public async dispatchDirectly(envelope: EventEnvelope): Promise<void> {
    // 1. Kiểm tra tính Idempotent: Nếu eventId đã được xử lý trong vòng 24h thì bỏ qua
    if (await this.isEventAlreadyProcessed(envelope.id)) {
      console.log(
        `[EventBus] ⏭️ Duplicate event ${envelope.id} skipped (Idempotent protection)`,
      );
      return;
    }

    const handlers = this.handlers.get(envelope.name);
    if (!handlers || handlers.size === 0) {
      // Không có consumer đăng ký cho topic này
      await this.markEventProcessed(envelope.id);
      return;
    }

    // 2. Thực thi toàn bộ consumers song song
    const handlerPromises = Array.from(handlers).map(async (handler) => {
      await handler(envelope);
    });

    await Promise.all(handlerPromises);

    // 3. Đánh dấu đã xử lý thành công
    await this.markEventProcessed(envelope.id);
  }

  /**
   * Kiểm tra xem sự kiện đã từng được xử lý chưa (Idempotency Check)
   * Kết hợp Redis phân tán (multi-pod) và In-Memory cache fallback (SEC-18).
   */
  public async isEventAlreadyProcessed(eventId: string): Promise<boolean> {
    // 1. Kiểm tra Redis phân tán cho cụm multi-pod / replicas
    if (this.isRedisAvailable && this.redisConnection) {
      try {
        const cached = await this.redisConnection.get(`idempotency:event:${eventId}`);
        if (cached) return true;
      } catch {
        // Fallback sang in-memory nếu Redis trục trặc
      }
    }

    // 2. Fallback sang In-Memory Cache
    const expiresAt = this.processedEventIds.get(eventId);
    if (!expiresAt) return false;
    if (Date.now() > expiresAt) {
      this.processedEventIds.delete(eventId);
      return false;
    }
    return true;
  }

  public async markEventProcessed(eventId: string): Promise<void> {
    // 1. Ghi nhận vào Redis phân tán với TTL 24 giờ (SEC-18)
    if (this.isRedisAvailable && this.redisConnection) {
      try {
        await this.redisConnection.set(
          `idempotency:event:${eventId}`,
          "1",
          "EX",
          Math.floor(EVENT_BUS_CONSTANTS.IDEMPOTENCY_TTL_MS / 1000),
        );
      } catch {
        // Fallback
      }
    }

    // 2. Ghi nhận vào In-Memory Cache
    if (this.processedEventIds.size >= 10000) {
      const now = Date.now();
      for (const [k, exp] of this.processedEventIds.entries()) {
        if (exp <= now) this.processedEventIds.delete(k);
      }
      if (this.processedEventIds.size >= 10000) {
        const firstKey = this.processedEventIds.keys().next().value;
        if (firstKey) this.processedEventIds.delete(firstKey);
      }
    }

    this.processedEventIds.set(
      eventId,
      Date.now() + EVENT_BUS_CONSTANTS.IDEMPOTENCY_TTL_MS,
    );
  }

  /**
   * Đưa sự kiện vào Dead-Letter Queue (DLQ) khi vượt quá số lần thử tối đa
   */
  public async moveToDlq(
    envelope: EventEnvelope,
    error: string,
    attempts: number,
  ): Promise<void> {
    const sanitizedEnvelope: EventEnvelope = {
      ...envelope,
      payload: this.redactSensitivePayloadFields(envelope.payload),
    };
    const record: DlqRecord = {
      envelope: sanitizedEnvelope,
      error,
      failedAt: Date.now(),
      attempts,
    };

    this.dlqEvents.push(record);
    if (this.dlqEvents.length > 500) {
      this.dlqEvents.shift();
    }

    if (this.isRedisAvailable && this.dlqQueue) {
      try {
        await this.dlqQueue.add("poison-event", record, {
          jobId: `dlq-${envelope.id}`,
        });
      } catch {
        // Fallback in-memory DLQ
      }
    }

    console.error(
      `[EventBus] ☠️ Event moved to DLQ: [${envelope.name}] ID: ${envelope.id} - Reason: ${error}`,
    );
  }

  /**
   * Transactional Outbox Relay:
   * Quét các bản ghi PENDING trong bảng outbox_events, gửi tới consumers và cập nhật PUBLISHED.
   * Đây là hạt nhân của Transactional Outbox Pattern chống mất mát sự kiện khi hệ thống crash.
   */
  public async relayPendingOutboxEvents(
    batchSize: number = EVENT_BUS_CONSTANTS.OUTBOX_BATCH_SIZE,
  ): Promise<number> {
    try {
      const pendingRecords =
        await this.outboxRepo.claimPendingEvents(batchSize);
      if (!pendingRecords || pendingRecords.length === 0) {
        return 0;
      }

      let publishedCount = 0;

      for (const record of pendingRecords) {
        const traceId = extractTraceIdFromPayload(record.payload) || record.id;
        await runWithTraceContext(
          { traceId, requestId: traceId, service: "notification-service", source: "outbox" },
          async () => {
            try {
              const decryptedPayload = this.decryptSensitivePayloadFields(
                record.payload,
              );

              const envelope: EventEnvelope = {
                id: record.id,
                name: record.eventType as EventName,
                payload: decryptedPayload,
                aggregateId: record.aggregateId,
                timestamp: record.createdAt.getTime(),
                traceId,
                source: "notification-service-outbox-relay",
              };

              // Nếu tiến trình hiện tại có handler cho sự kiện này -> dispatch trực tiếp
              if (
                this.handlers.has(record.eventType) &&
                (this.handlers.get(record.eventType)?.size || 0) > 0
              ) {
                await this.dispatchDirectly(envelope);
              } else {
                // Ngược lại: bắt buộc phải enqueue durable vào BullMQ trước khi markPublished
                const enqueued = await this.enqueueEnvelope(envelope, {
                  skipInMemoryFallback: true,
                });
                if (!enqueued) {
                  throw new Error(
                    `[EventBus] Redis BullMQ unavailable for outbox relay of ${record.eventType}`,
                  );
                }
              }

              await this.outboxRepo.markPublished(record.id);
              publishedCount++;
            } catch (err: any) {
              await this.outboxRepo.markFailed(
                record.id,
                err?.message || String(err),
                EVENT_BUS_CONSTANTS.DEFAULT_MAX_ATTEMPTS,
              );
            }
          },
        );
      }

      return publishedCount;
    } catch (err: any) {
      console.warn("[EventBus] Outbox relay error:", err?.message || err);
      return 0;
    }
  }

  /**
   * Danh sách tên các trường dữ liệu nhạy cảm cần được mã hóa trước khi ghi vào Outbox CSDL
   */
  private static readonly SENSITIVE_FIELD_NAMES = new Set([
    "verifytoken",
    "resettoken",
    "deactivationtoken",
    "otp",
    "code",
    "temppassword",
    "password",
    "token",
    "secret",
    "refreshtoken",
    "twofactorcode",
    "verificationcode",
  ]);

  /**
   * Mã hóa các trường dữ liệu nhạy cảm (tokens, OTP, password, secrets) trong payload
   * trước khi lưu vào bảng outbox_events nhằm chống rò rỉ plain-text trong CSDL và Redis queue (SEC-09).
   */
  public encryptSensitivePayloadFields<T>(payload: T): T {
    if (!payload || typeof payload !== "object") return payload;
    const clone = { ...(payload as any) };

    for (const key of Object.keys(clone)) {
      if (
        EventBusService.SENSITIVE_FIELD_NAMES.has(key.toLowerCase()) &&
        typeof clone[key] === "string" &&
        !clone[key].startsWith("enc:")
      ) {
        try {
          clone[key] = `enc:${encryptSecret(clone[key])}`;
        } catch {
          // Giữ nguyên nếu chưa có master key trong môi trường test
        }
      }
    }

    return clone as T;
  }

  /**
   * Giải mã các trường dữ liệu nhạy cảm khi đọc từ bảng outbox_events để chuyển tiếp tới subscribers
   */
  public decryptSensitivePayloadFields<T>(payload: T): T {
    if (!payload || typeof payload !== "object") return payload;
    const clone = { ...(payload as any) };

    for (const key of Object.keys(clone)) {
      if (
        EventBusService.SENSITIVE_FIELD_NAMES.has(key.toLowerCase()) &&
        typeof clone[key] === "string" &&
        clone[key].startsWith("enc:")
      ) {
        try {
          clone[key] = decryptSecret(clone[key].slice(4));
        } catch {
          // Giữ nguyên nếu giải mã thất bại
        }
      }
    }

    return clone as T;
  }

  public redactSensitivePayloadFields<T>(payload: T): T {
    if (!payload || typeof payload !== "object") return payload;
    const clone = { ...(payload as Record<string, unknown>) };
    for (const key of Object.keys(clone)) {
      if (EventBusService.SENSITIVE_FIELD_NAMES.has(key.toLowerCase())) {
        clone[key] = "[REDACTED]";
      }
    }
    return clone as T;
  }

  /**
   * Các phương thức phục vụ kiểm thử và quan sát
   */
  public getDlqEvents(): DlqRecord[] {
    return [...this.dlqEvents];
  }

  public clearDlq(): void {
    this.dlqEvents = [];
  }

  public clearProcessedCache(): void {
    this.processedEventIds.clear();
  }

  public getSubscriberCount(eventName: string): number {
    return this.handlers.get(eventName)?.size ?? 0;
  }

  public async close(): Promise<void> {
    this.handlers.clear();
    this.inMemoryQueue = [];
    if (this.queue) {
      await this.queue.close().catch(() => {});
    }
    if (this.notificationQueue) {
      await this.notificationQueue.close().catch(() => {});
    }
    if (this.identityQueue) {
      await this.identityQueue.close().catch(() => {});
    }
    if (this.dlqQueue) {
      await this.dlqQueue.close().catch(() => {});
    }
    if (this.redisConnection) {
      this.redisConnection.disconnect();
    }
  }
}

export const eventBus = new EventBusService();
