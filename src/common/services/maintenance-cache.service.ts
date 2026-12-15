import { MAINTENANCE_STATUS } from "../constants/maintenance.constant";
import { getSharedRateLimitRedisClient } from "../../middlewares/rate-limit.middleware";
import {
  SharedMaintenanceState,
  parseSharedMaintenancePayload,
} from "../helpers/maintenance-guard.helper";

export type MaintenanceConfig = SharedMaintenanceState;

const CACHE_TTL_MS = 2000;
let cachedConfig: MaintenanceConfig | null = null;
let cachedAt = 0;

export const maintenanceCacheService = {
  async getConfig(): Promise<MaintenanceConfig> {
    if (
      process.env.MAINTENANCE_MODE === "true" ||
      process.env.MAINTENANCE_ENABLED === "true"
    ) {
      return {
        enabled: true,
        status: MAINTENANCE_STATUS.MAINTENANCE,
      };
    }

    const now = Date.now();
    if (cachedConfig && now - cachedAt < CACHE_TTL_MS) {
      return cachedConfig;
    }

    let resolved: MaintenanceConfig = {
      enabled: false,
      status: MAINTENANCE_STATUS.ONLINE,
    };

    try {
      const redis = getSharedRateLimitRedisClient();
      if (redis && (redis.status === undefined || redis.status === "ready")) {
        const raw = await redis.get("system:maintenance");
        const parsed = parseSharedMaintenancePayload(raw);
        if (parsed && (parsed.enabled || parsed.status !== MAINTENANCE_STATUS.ONLINE)) {
          resolved = parsed;
        }
      }
    } catch {
      // Fail open to ONLINE if Redis cache lookup is unavailable
    }

    cachedConfig = resolved;
    cachedAt = now;
    return resolved;
  },
};
