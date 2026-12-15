import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { maintenanceGuard } from "../src/middlewares/maintenance.middleware";
import { maintenanceCacheService } from "../src/common/services/maintenance-cache.service";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("M8 Wave 2 Notification Maintenance Guard (READ_ONLY & Dynamic Bypass)", () => {
  it("preserves READ_ONLY mode and dynamic bypasses through maintenanceCacheService", async () => {
    const origGetConfig = maintenanceCacheService.getConfig;
    try {
      maintenanceCacheService.getConfig = async () => ({
        enabled: true,
        status: "READ_ONLY",
        bypassRoles: ["ADMIN", "SAFETY_MANAGER"],
        bypassPermissions: ["MAINTENANCE_BYPASS"],
        bypassIps: ["172.16.0.0/16"],
      });

      const guard = maintenanceGuard();

      // GET allowed for non-admin during READ_ONLY
      let errGet: any;
      await guard(
        {
          method: "GET",
          originalUrl: "/api/v1/notifications",
          ip: "203.0.113.5",
          user: { role: "SAFETY_OFFICER", permissions: [] },
        } as any,
        {} as any,
        (err?: any) => {
          errGet = err;
        },
      );
      assert.equal(errGet, undefined);

      // POST blocked for non-admin during READ_ONLY
      let errPost: any;
      await guard(
        {
          method: "POST",
          originalUrl: "/api/v1/notifications",
          ip: "203.0.113.5",
          user: { role: "SAFETY_OFFICER", permissions: [] },
        } as any,
        {} as any,
        (err?: any) => {
          errPost = err;
        },
      );
      assert.equal(errPost?.statusCode, 503);
      assert.equal(errPost?.code, ERROR_CODE.SYSTEM_MAINTENANCE);

      // POST allowed via whitelisted IP
      let errIp: any;
      await guard(
        {
          method: "POST",
          originalUrl: "/api/v1/notifications",
          ip: "172.16.8.42",
          user: { role: "SAFETY_OFFICER", permissions: [] },
        } as any,
        {} as any,
        (err?: any) => {
          errIp = err;
        },
      );
      assert.equal(errIp, undefined);
    } finally {
      maintenanceCacheService.getConfig = origGetConfig;
    }
  });
});

