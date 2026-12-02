import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createRequireGatewayOrigin } from "../src/middlewares/request-id.middleware";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("ID-P0-01 Notification Service: requireGatewayOrigin query-string bypass prevention", () => {
  const trustedSecret = "test_traefik_internal_secret_notif_p0_01";
  const middleware = createRequireGatewayOrigin(trustedSecret);

  it("rejects protected endpoints carrying /health or security.txt substrings in query string", () => {
    const bypassAttempts = [
      { path: "/api/v1/notifications", originalUrl: "/api/v1/notifications?x=/health" },
      { path: "/api/v1/notifications", originalUrl: "/api/v1/notifications?y=security.txt" },
      { path: "/api/v1/notifications/preferences", originalUrl: "/api/v1/notifications/preferences?next=/health" },
    ];

    for (const reqShape of bypassAttempts) {
      let errorThrown: any = null;
      middleware({ headers: {}, ...reqShape } as any, {} as any, (err?: any) => {
        errorThrown = err || null;
      });
      assert.ok(errorThrown, `Must block ${reqShape.originalUrl}`);
      assert.equal(errorThrown.statusCode, 403);
      assert.equal(errorThrown.code, ERROR_CODE.GATEWAY_REQUIRED);
    }
  });

  it("allows exact health and security.txt paths", () => {
    const validPaths = [
      { path: "/health", originalUrl: "/health" },
      { path: "/api/v1/notifications/health", originalUrl: "/api/v1/notifications/health?probe=1" },
      { path: "/.well-known/security.txt", originalUrl: "/.well-known/security.txt" },
      { path: "/api/v1/.well-known/security.txt", originalUrl: "/api/v1/.well-known/security.txt" },
    ];

    for (const reqShape of validPaths) {
      let errorThrown: any = null;
      let nextCalled = false;
      middleware({ headers: {}, ...reqShape } as any, {} as any, (err?: any) => {
        errorThrown = err || null;
        nextCalled = true;
      });
      assert.equal(nextCalled, true);
      assert.equal(errorThrown, null, `Must allow ${reqShape.originalUrl}`);
    }
  });
});
