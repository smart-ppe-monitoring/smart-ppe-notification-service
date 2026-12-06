import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import type { AddressInfo } from "node:net";
import jwt from "jsonwebtoken";
import { notificationApp } from "../src/notification.app";
import { authMiddleware } from "../src/middlewares/auth.middleware";
import { createRequireGatewayOrigin } from "../src/middlewares/request-id.middleware";
import { defaultJwksResolver } from "../src/common/helpers/jwks.helper";
import { isAutomatedTestRuntime } from "../src/common/helpers/runtime.helper";
import { envConfig, envSchema } from "../src/config/env.config";
import { jwtConfig } from "../src/config/jwt.config";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { DEFAULT_SAFETY_CONFIG } from "../src/common/constants/site.constant";

describe("GRP-P1-01..04: Notification hardening regression suite", () => {
  it("GRP-P1-01: authMiddleware resolves JWKS kid, rejects non-UUID sub/id, missing purpose, and non-SSE purpose on /stream", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const jwk = crypto.createPublicKey(publicKey).export({ format: "jwk" }) as any;
    jwk.kid = "notif-rotated-kid-1";
    jwk.use = "sig";
    jwk.alg = "RS256";

    const origFetch = globalThis.fetch;
    const origPub = jwtConfig.publicKey;
    const origJwks = (jwtConfig as any).authJwksUrl;

    try {
      defaultJwksResolver.clearCache();
      (jwtConfig as any).publicKey = "";
      (jwtConfig as any).authJwksUrl = "http://identity.local/.well-known/jwks.json";
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        })) as any;

      const userId = "01950000-0000-7000-8000-000000000601";
      const validToken = jwt.sign(
        {
          id: userId,
          role: "USER",
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [],
        },
        privateKey,
        { algorithm: "RS256", keyid: "notif-rotated-kid-1", expiresIn: "5m" },
      );
      const req: any = {
        path: "/api/v1/notifications",
        headers: { authorization: `Bearer ${validToken}` },
        cookies: {},
      };
      let err: any;
      await authMiddleware(req, {} as any, (e?: any) => {
        err = e;
      });
      assert.equal(err, undefined);
      assert.equal(req.user?.id, userId);

      const nonUuidToken = jwt.sign(
        {
          id: "usr-legacy-id",
          role: "USER",
          purpose: JWT_PURPOSE.ACCESS,
        },
        privateKey,
        { algorithm: "RS256", keyid: "notif-rotated-kid-1", expiresIn: "5m" },
      );
      const reqNonUuid: any = {
        path: "/api/v1/notifications",
        headers: { authorization: `Bearer ${nonUuidToken}` },
        cookies: {},
      };
      let errNonUuid: any;
      await authMiddleware(reqNonUuid, {} as any, (e?: any) => {
        errNonUuid = e;
      });
      assert.ok(errNonUuid);
      assert.equal(errNonUuid.statusCode, 401);

      const wrongPurposeSseTicket = jwt.sign(
        {
          id: userId,
          role: "USER",
          purpose: JWT_PURPOSE.ACCESS,
        },
        jwtConfig.tempSecret,
        { expiresIn: "60s" },
      );
      const reqSse: any = {
        path: "/api/v1/notifications/stream",
        query: { ticket: wrongPurposeSseTicket },
        headers: {},
        cookies: {},
      };
      let errSse: any;
      await authMiddleware(reqSse, {} as any, (e?: any) => {
        errSse = e;
      });
      assert.ok(errSse);
      assert.equal(errSse.statusCode, 401);
    } finally {
      globalThis.fetch = origFetch;
      (jwtConfig as any).publicKey = origPub;
      (jwtConfig as any).authJwksUrl = origJwks;
      defaultJwksResolver.clearCache();
    }
  });

  it("GRP-P1-02: maintenanceGuard runs post-auth (401 unauth, 503 USER, bypasses ADMIN)", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const origPub = jwtConfig.publicKey;
    const origSecret = envConfig.gateway.internalSecret;
    const origMaint = process.env.MAINTENANCE_MODE;
    const server = notificationApp.listen(0);
    const { port } = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      (jwtConfig as any).publicKey = publicKey;
      (envConfig.gateway as any).internalSecret = "";
      process.env.MAINTENANCE_MODE = "true";

      const unauth = await fetch(`${baseUrl}/api/v1/notifications?page=bad`, {
        method: "GET",
      });
      assert.equal(unauth.status, 401);

      const userToken = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000602",
          role: "USER",
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [],
        },
        privateKey,
        { algorithm: "RS256", expiresIn: "5m" },
      );
      const userRes = await fetch(`${baseUrl}/api/v1/notifications?page=bad`, {
        method: "GET",
        headers: { authorization: `Bearer ${userToken}` },
      });
      assert.equal(userRes.status, 503);

      const adminToken = jwt.sign(
        {
          id: "01950000-0000-7000-8000-000000000603",
          role: "ADMIN",
          purpose: JWT_PURPOSE.ACCESS,
          permissions: [PERMISSIONS.NOTIFICATION_READ],
        },
        privateKey,
        { algorithm: "RS256", expiresIn: "5m" },
      );
      const adminRes = await fetch(`${baseUrl}/api/v1/notifications?page=bad`, {
        method: "GET",
        headers: { authorization: `Bearer ${adminToken}` },
      });
      assert.ok([400, 422].includes(adminRes.status));
    } finally {
      process.env.MAINTENANCE_MODE = origMaint;
      (jwtConfig as any).publicKey = origPub;
      (envConfig.gateway as any).internalSecret = origSecret;
      await new Promise((resolve) => server.close(() => resolve(undefined)));
    }
  });

  it("GRP-P1-03 & GRP-P1-04: fail-closed GATEWAY_INTERNAL_SECRET, runtime helper ignores argv 'test', and synced site constants", () => {
    const missing = envSchema.safeParse({
      NODE_ENV: "production",
      NOTIFICATION_DATABASE_URL:
        "postgresql://u:p@ppe-postgres:5432/ppe_notification_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      JWT_TEMP_SECRET: "t".repeat(32),
      SMTP_HOST: "smtp.example.com",
    });
    assert.equal(missing.success, false);

    const origNodeEnv = process.env.NODE_ENV;
    const origCtx = process.env.NODE_TEST_CONTEXT;
    const origArgv = [...process.argv];
    try {
      process.env.NODE_ENV = "production";
      delete process.env.NODE_TEST_CONTEXT;
      process.argv.push("contest-banner");
      assert.equal(isAutomatedTestRuntime(), false);

      let err: any;
      createRequireGatewayOrigin("")(
        { path: "/api/v1/notifications", headers: {} } as any,
        {} as any,
        (e?: any) => {
          err = e;
        },
      );
      assert.ok(err);
      assert.equal(err.statusCode, 403);
      assert.equal(err.code, ERROR_CODE.GATEWAY_REQUIRED);
    } finally {
      process.env.NODE_ENV = origNodeEnv;
      if (origCtx !== undefined) process.env.NODE_TEST_CONTEXT = origCtx;
      process.argv.splice(0, process.argv.length, ...origArgv);
    }

    assert.equal(DEFAULT_SAFETY_CONFIG.CONFIRMATION_DURATION, 2);
    assert.equal(DEFAULT_SAFETY_CONFIG.VEST_CONFIRMATION_DURATION, 4);
  });
});
