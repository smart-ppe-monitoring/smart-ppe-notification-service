import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
import cookieParser from "cookie-parser";
import {
  errorMiddleware,
  notFoundMiddleware,
} from "./middlewares/error.middleware";
import notificationRoute from "./modules/notification/notification.route";
import { zaloBotRouter, zaloWebhookRouter } from "./modules/zalo-bot/zalo-bot.route";
import { rateLimitMiddleware, getSharedRateLimitRedisClient } from "./middlewares/rate-limit.middleware";
import { notificationPrisma } from "./database/notification.client";
import {
  requestIdMiddleware,
  requireGatewayOrigin,
} from "./middlewares/request-id.middleware";
import { envConfig } from "./config/env.config";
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
notificationApp.use(
  morgan(envConfig.nodeEnv === "production" ? "combined" : "dev"),
);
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
  let ok: boolean;
  let checks: { database: string; redis: string };

  if (cachedHealth && now < cachedHealth.expiresAt) {
    ok = cachedHealth.ok;
    checks = cachedHealth.checks;
  } else {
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

    ok = dbOk && redisOk;
    checks = {
      database: dbOk ? "up" : "down",
      redis: redisStatus,
    };
    cachedHealth = { ok, checks, expiresAt: now + HEALTH_CACHE_TTL_MS };
  }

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
