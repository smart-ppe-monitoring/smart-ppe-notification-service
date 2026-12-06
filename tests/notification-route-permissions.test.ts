import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import express from "express";
import jwt from "jsonwebtoken";
import { jwtConfig } from "../src/config/jwt.config";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { NotificationService } from "../src/modules/notification/notification.service";
import { requirePermission } from "../src/middlewares/permission.middleware";
import { errorMiddleware } from "../src/middlewares/error.middleware";

describe("Notification Route Permissions (M0-02)", () => {
  it("notification.route.ts enforces NOTIFICATION_READ on inbox, preferences, stream-ticket, and stream routes", () => {
    const routeCode = fs.readFileSync(
      path.resolve(__dirname, "../src/modules/notification/notification.route.ts"),
      "utf-8",
    );

    const guardedRoutes = [
      '"/stream-ticket"',
      '"/stream"',
      '"/"',
      '"/unread-count"',
      '"/read-all"',
      '"/archive-read"',
      '"/:id/read"',
      '"/:id/archive"',
      '"/:id/unarchive"',
      '"/:id"',
      '"/preferences"',
    ];

    for (const routePath of guardedRoutes) {
      assert.ok(
        routeCode.includes(routePath),
        `Expected route ${routePath} to exist in notification.route.ts`,
      );
    }

    const occurrences =
      routeCode.match(/requirePermission\(PERMISSIONS\.NOTIFICATION_READ\)/g)
        ?.length ?? 0;
    assert.ok(
      occurrences >= 12,
      `Expected at least 12 NOTIFICATION_READ permission guards, got ${occurrences}`,
    );
  });

  it("createStreamTicket propagates explicit permissions into SSE ticket payload", () => {
    const service = new NotificationService();
    const result = service.createStreamTicket({
      id: "01950000-0000-7000-8000-000000000010",
      email: "officer@ppe.local",
      role: ROLES.SAFETY_OFFICER,
      permissions: [PERMISSIONS.NOTIFICATION_READ],
    });

    const decoded = jwt.verify(result.ticket, jwtConfig.tempSecret) as {
      purpose?: string;
      permissions?: string[];
    };
    assert.equal(decoded.purpose, JWT_PURPOSE.SSE_STREAM_TICKET);
    assert.deepEqual(decoded.permissions, [PERMISSIONS.NOTIFICATION_READ]);
  });

  it("requirePermission(NOTIFICATION_READ) blocks non-admin with empty permissions and allows holder", async () => {
    const app = express();
    app.use((req, _res, next) => {
      const mode = req.headers["x-test-mode"];
      req.user = {
        id: "01950000-0000-7000-8000-000000000011",
        role: ROLES.USER,
        permissions:
          mode === "allowed" ? [PERMISSIONS.NOTIFICATION_READ] : [],
      };
      next();
    });
    app.get(
      "/unread-count",
      requirePermission(PERMISSIONS.NOTIFICATION_READ),
      (_req, res) => res.json({ success: true, data: { unreadCount: 0 } }),
    );
    app.use(errorMiddleware);

    const server = app.listen(0);
    try {
      const addr = server.address() as { port: number };
      const denied = await fetch(`http://127.0.0.1:${addr.port}/unread-count`, {
        headers: { "x-test-mode": "denied" },
      });
      assert.equal(denied.status, 403);

      const allowed = await fetch(`http://127.0.0.1:${addr.port}/unread-count`, {
        headers: { "x-test-mode": "allowed" },
      });
      assert.equal(allowed.status, 200);
    } finally {
      server.close();
    }
  });
});
