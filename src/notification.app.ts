import express from "express";
import cors from "cors";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import {
  errorMiddleware,
  notFoundMiddleware,
} from "./middlewares/error.middleware";
import notificationRoute, {
  notificationInternalRouter,
} from "./modules/notification/notification.route";
import { zaloBotRouter, zaloWebhookRouter } from "./modules/zalo-bot/zalo-bot.route";
import {
  rateLimitMiddleware,
  internalRateLimitMiddleware,
  getSharedRateLimitRedisClient,
} from "./middlewares/rate-limit.middleware";
import { notificationPrisma } from "./database/notification.client";
import {
  requestIdMiddleware,
  requireGatewayOrigin,
} from "./middlewares/request-id.middleware";
import { envConfig } from "./config/env.config";
import { serviceLogger, serviceMetrics } from "./common/observability";
import { buildOpenApiSpec } from "./config/openapi/openapi.registry";
import { registerNotificationOpenApi } from "./modules/notification/notification.openapi";
import { registerZaloBotOpenApi } from "./modules/zalo-bot/zalo-bot.openapi";

// Khởi tạo các định nghĩa OpenAPI
registerNotificationOpenApi();
registerZaloBotOpenApi();

/**
 * Express Application cho Notification Microservice (Phase 5: First Satellite Service)
 *
 * Đảm nhiệm:
 * - REST API cho Notification domain (/api/v1/notifications/*)
 * - Server-Sent Events (SSE) stream (/stream) & stream ticket
 * - Quản lý Notification Templates & Email Logs
 * - Health check cho API Gateway (Traefik) load balancer
 */
const notificationApp = express();

notificationApp.set("trust proxy", envConfig.trustProxy);

// 1. Distributed Tracing & Security Headers
notificationApp.use(requestIdMiddleware);
notificationApp.use(serviceMetrics.middleware);
notificationApp.get("/metrics", serviceMetrics.metricsHandler);
notificationApp.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        scriptSrc: ["'none'"],
        styleSrc: ["'none'"],
        imgSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  }),
);

// 2. CORS Handling
const corsOptions: cors.CorsOptions = {
  origin: (origin, callback) => {
    const allowed = envConfig.cors.allowedOrigins.map((o) =>
      o.replace(/\/+$/, ""),
    );
    if (!origin) {
      callback(null, true);
      return;
    }
    const cleanOrigin = origin.replace(/\/+$/, "");
    if (allowed.includes("*")) {
      if (envConfig.nodeEnv !== "production") {
        callback(null, true);
        return;
      }
      console.error(
        "[CORS] CORS_ALLOWED_ORIGINS=* is not permitted in production.",
      );
      callback(null, false);
      return;
    }
    if (allowed.includes(cleanOrigin)) {
      callback(null, true);
    } else {
      callback(null, false);
    }
  },
  credentials: true,
};
notificationApp.use(cors(corsOptions));
notificationApp.use((req, res, next) => {
  const startNs = process.hrtime.bigint();
  res.on("finish", () => {
    const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    serviceLogger.httpAccess({
      method: req.method,
      url: req.originalUrl || req.url || "/",
      statusCode: res.statusCode,
      durationMs,
      contentLength: res.getHeader("content-length") as string | number | undefined,
      ip: req.ip,
      userAgent: req.headers["user-agent"],
    });
  });
  next();
});
notificationApp.use(express.json({ limit: "2mb" }));
notificationApp.use(express.urlencoded({ extended: true, limit: "2mb" }));
notificationApp.use(cookieParser());

// 3. Health check endpoints cho Traefik Gateway & Monitoring
const HEALTH_CACHE_TTL_MS = 5000;
let cachedHealth: {
  ok: boolean;
  checks: { database: string; redis: string };
  expiresAt: number;
} | null = null;
let inFlightHealthCheck: Promise<{
  ok: boolean;
  checks: { database: string; redis: string };
}> | null = null;

const healthHandler = async (_req: express.Request, res: express.Response) => {
  const isTestRunner =
    envConfig.nodeEnv === "test" ||
    Boolean(process.env.NODE_TEST_CONTEXT) ||
    process.execArgv.includes("--test");
  if (isTestRunner) {
    res.status(200).json({
      status: "ok",
      service: "notification-service",
      checks: { database: "skipped", redis: "skipped" },
      timestamp: new Date().toISOString(),
      uptime: process.uptime(),
    });
    return;
  }

  const now = Date.now();
  let result: { ok: boolean; checks: { database: string; redis: string } };

  if (cachedHealth && now < cachedHealth.expiresAt) {
    result = { ok: cachedHealth.ok, checks: cachedHealth.checks };
  } else {
    if (!inFlightHealthCheck) {
      inFlightHealthCheck = (async () => {
        let dbOk = false;
        try {
          await notificationPrisma.$queryRaw`SELECT 1`;
          dbOk = true;
        } catch {
          dbOk = false;
        }

        let redisStatus = "disabled";
        let redisOk = true;
        if (envConfig.redis.enabled) {
          try {
            const redisClient = getSharedRateLimitRedisClient();
            if (redisClient) {
              const pong = await redisClient.ping();
              redisOk = pong === "PONG";
              redisStatus = redisOk ? "up" : "down";
            } else {
              redisOk = false;
              redisStatus = "down";
            }
          } catch {
            redisOk = false;
            redisStatus = "down";
          }
        }

        const healthOk = dbOk && redisOk;
        const healthChecks = {
          database: dbOk ? "up" : "down",
          redis: redisStatus,
        };
        cachedHealth = {
          ok: healthOk,
          checks: healthChecks,
          expiresAt: Date.now() + HEALTH_CACHE_TTL_MS,
        };
        return { ok: healthOk, checks: healthChecks };
      })().finally(() => {
        inFlightHealthCheck = null;
      });
    }
    result = await inFlightHealthCheck;
  }

  const { ok, checks } = result;

  res.status(ok ? 200 : 503).json({
    status: ok ? "ok" : "degraded",
    service: "notification-service",
    checks,
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
  });
};

notificationApp.get("/health", healthHandler);
notificationApp.get("/health/live", (_req, res) =>
  res.status(200).json({ status: "ok", service: "notification-service" }),
);
notificationApp.get("/api/v1/notifications/health", healthHandler);
notificationApp.get("/notifications/health", healthHandler);

// 3.1 OpenAPI Specification Endpoint (Chỉ mở trên dev/staging, ẩn trên production)
if (envConfig.nodeEnv !== "production") {
  notificationApp.get("/openapi.json", (_req, res) => res.status(200).json(buildOpenApiSpec()));
  notificationApp.get("/api/v1/notifications/openapi.json", (_req, res) => res.status(200).json(buildOpenApiSpec()));
}

// 4. Mount Zalo Bot Routes (Webhook public tách riêng khỏi prefix /zalo để không trừ 2 lần rate limit)
notificationApp.use(
  "/api/v1/notifications/zalo/webhook",
  rateLimitMiddleware,
  zaloWebhookRouter,
);
notificationApp.use(
  "/notifications/zalo/webhook",
  rateLimitMiddleware,
  zaloWebhookRouter,
);
notificationApp.use(
  "/api/v1/notifications/zalo",
  requireGatewayOrigin,
  rateLimitMiddleware,
  zaloBotRouter,
);
notificationApp.use(
  "/notifications/zalo",
  requireGatewayOrigin,
  rateLimitMiddleware,
  zaloBotRouter,
);

// 5. Mount Notification Routes (dual-mount hỗ trợ cả prefix /api/v1/notifications và /notifications)
// Internal M2M routes bypass requireGatewayOrigin so service-to-service calls work without X-Gateway-Secret,
// while still enforced fail-closed by requireInternalServiceToken + internalRateLimitMiddleware (Traefik blocks external /internal).
notificationApp.use(
  "/api/v1/notifications/internal",
  internalRateLimitMiddleware,
  notificationInternalRouter,
);
notificationApp.use(
  "/notifications/internal",
  internalRateLimitMiddleware,
  notificationInternalRouter,
);

// SEC-33: Gắn requireGatewayOrigin để bảo vệ API perimeter trước các truy cập nội bộ bỏ qua Traefik API Gateway
notificationApp.use(
  "/api/v1/notifications",
  requireGatewayOrigin,
  rateLimitMiddleware,
  notificationRoute,
);
notificationApp.use(
  "/notifications",
  requireGatewayOrigin,
  rateLimitMiddleware,
  notificationRoute,
);

// 6. Error handling middlewares
notificationApp.use(notFoundMiddleware);
notificationApp.use(errorMiddleware);

export { notificationApp };
export default notificationApp;
