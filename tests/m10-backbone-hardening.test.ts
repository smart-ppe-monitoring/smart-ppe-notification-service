import { describe, it } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { envSchema } from "../src/config/env.config";
import { EventBusService } from "../src/common/services/event-bus.service";
import { SseManagerService } from "../src/common/services/sse-manager.service";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { notificationInternalRouter } from "../src/modules/notification/notification.route";
import { internalRateLimitMiddleware } from "../src/middlewares/rate-limit.middleware";

describe("M10 Notification Service Backbone Hardening", () => {
  it("mounts notificationInternalRouter outside requireGatewayOrigin so M2M calls pass gateway boundary", async () => {
    const app = express();
    app.use(express.json());
    app.use(
      "/api/v1/notifications/internal",
      internalRateLimitMiddleware,
      notificationInternalRouter,
    );
    app.use(
      "/api/v1/notifications",
      (req, res, next) => {
        if (req.headers[GATEWAY_HEADERS.INTERNAL_SECRET] !== "gw-secret") {
          res.status(403).json({ success: false, message: "Gateway required" });
          return;
        }
        next();
      },
      (_req, res) => res.status(200).json({ ok: true }),
    );
    app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      res.status(err?.statusCode || 500).json({ success: false, code: err?.code, message: err?.message });
    });

    const server = app.listen(0);
    try {
      const { port } = server.address() as { port: number };
      // Calling internal M2M route WITHOUT X-Gateway-Secret reaches requireInternalServiceToken (401/503), NOT Gateway 403
      const m2mRes = await fetch(`http://127.0.0.1:${port}/api/v1/notifications/internal/trigger-incident`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      assert.notEqual(m2mRes.status, 403);

      // Calling public prefix without X-Gateway-Secret is still rejected with 403 Gateway required
      const publicRes = await fetch(`http://127.0.0.1:${port}/api/v1/notifications/unread-count`);
      assert.equal(publicRes.status, 403);
    } finally {
      server.close();
    }
  });

  it("EventBusService.relayPendingOutboxEvents does not markPublished when BullMQ/Redis is offline", async () => {
    const bus = new EventBusService();
    let markedPublished = false;
    let markedFailed = false;

    (bus as any).isRedisAvailable = false;
    (bus as any).outboxRepo = {
      claimPendingEvents: async () => [
        {
          id: "01950000-0000-7000-8000-000000000099",
          eventType: "unknown.remote.event",
          payload: { ok: true },
          aggregateId: null,
          createdAt: new Date(),
        },
      ],
      markPublished: async () => {
        markedPublished = true;
      },
      markFailed: async () => {
        markedFailed = true;
      },
    };

    const count = await bus.relayPendingOutboxEvents(10);
    assert.equal(count, 0);
    assert.equal(markedPublished, false);
    assert.equal(markedFailed, true);
  });

  it("SseManagerService.sendHeartbeat prunes throwing or ended response streams safely", () => {
    const sse = new SseManagerService();
    const okWrites: string[] = [];
    const aliveRes = {
      writableEnded: false,
      destroyed: false,
      write: (chunk: string) => {
        okWrites.push(chunk);
        return true;
      },
      end: () => {},
    } as any;
    const deadRes = {
      writableEnded: false,
      destroyed: false,
      write: () => {
        throw new Error("ECONNRESET");
      },
      end: () => {},
    } as any;

    (sse as any).userStreams.set("u1", new Set([aliveRes, deadRes]));
    assert.doesNotThrow(() => (sse as any).sendHeartbeat());
    assert.equal(okWrites.length, 1);
    assert.equal((sse as any).userStreams.get("u1").size, 1);
    assert.equal((sse as any).userStreams.get("u1").has(deadRes), false);
    sse.close();
  });

  it("envSchema rejects localhost DB URL and INTERNAL_SERVICE_TOKEN < 32 chars in production", () => {
    const base = {
      NODE_ENV: "production",
      JWT_ALGORITHM: "RS256",
      NOTIFICATION_DATABASE_URL:
        "postgresql://ppe_notification_user:pass@ppe-postgres:5432/ppe_notification_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
      JWT_TEMP_SECRET: "t".repeat(32),
    };

    const localhostRes = envSchema.safeParse({
      ...base,
      NOTIFICATION_DATABASE_URL: "postgresql://user:pass@localhost:5433/db",
    });
    assert.equal(localhostRes.success, false);

    const shortInternalRes = envSchema.safeParse({
      ...base,
      INTERNAL_SERVICE_TOKEN: "i".repeat(16),
    });
    assert.equal(shortInternalRes.success, false);
  });
});
