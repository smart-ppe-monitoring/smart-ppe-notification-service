import { Request, Response, NextFunction } from "express";
import { AppError } from "../common/errors/app-error";
import { ERROR_CODE } from "../common/errors/error-code";
import {
  MAINTENANCE_STATUS,
  DEFAULT_MAINTENANCE_CONFIG,
} from "../common/constants/maintenance.constant";
import { maintenanceCacheService } from "../common/services/maintenance-cache.service";
import { getSharedRateLimitRedisClient } from "./rate-limit.middleware";
import {
  SharedMaintenanceState,
  evaluateMaintenanceRequest,
  extractMaintenanceClientIp,
  parseSharedMaintenancePayload,
} from "../common/helpers/maintenance-guard.helper";

export interface MaintenanceGuardOptions {
  isMaintenanceMode?: boolean | (() => boolean | Promise<boolean>);
  exemptPaths?: (string | RegExp)[];
}

const DEFAULT_EXEMPT_PATHS: (string | RegExp)[] = [
  "/health",
  "/health/live",
  /^\/api\/v1\/notifications\/health/,
  /^\/notifications\/health/,
  /^\/openapi\.json/,
  /^\/api-docs/,
  /^\/api\/docs/,
  /security\.txt/,
];

async function resolveMaintenanceState(
  options?: MaintenanceGuardOptions,
): Promise<SharedMaintenanceState | null> {
  if (typeof options?.isMaintenanceMode === "function") {
    const active = await options.isMaintenanceMode();
    return active ? { enabled: true, status: MAINTENANCE_STATUS.MAINTENANCE } : null;
  }
  if (typeof options?.isMaintenanceMode === "boolean") {
    return options.isMaintenanceMode
      ? { enabled: true, status: MAINTENANCE_STATUS.MAINTENANCE }
      : null;
  }
  if (
    process.env.MAINTENANCE_MODE === "true" ||
    process.env.MAINTENANCE_ENABLED === "true"
  ) {
    return { enabled: true, status: MAINTENANCE_STATUS.MAINTENANCE };
  }

  try {
    const cacheConfig = await maintenanceCacheService.getConfig();
    const parsedCache = parseSharedMaintenancePayload(cacheConfig);
    if (parsedCache && (parsedCache.enabled || parsedCache.status !== MAINTENANCE_STATUS.ONLINE)) {
      return parsedCache;
    }
  } catch {
    // Ignore cache service errors and fall back to direct Redis lookup
  }

  const redis = getSharedRateLimitRedisClient();
  if (!redis) return null;

  try {
    const raw = await redis.get("system:maintenance");
    return parseSharedMaintenancePayload(raw);
  } catch {
    return null;
  }
}

/**
 * SEC-35: Middleware bảo vệ chế độ bảo trì hệ thống (Maintenance Guard).
 * Supports ONLINE, MAINTENANCE (full block), and READ_ONLY (GET/HEAD/OPTIONS allowed)
 * plus dynamic bypassRoles, bypassPermissions, and bypassIps.
 */
export function maintenanceGuard(options?: MaintenanceGuardOptions) {
  const exemptPaths = options?.exemptPaths ?? DEFAULT_EXEMPT_PATHS;

  return async (
    req: Request,
    _res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const state = await resolveMaintenanceState(options);
      if (!state || (!state.enabled && state.status === MAINTENANCE_STATUS.ONLINE)) {
        return next();
      }

      const path = req.originalUrl || req.url || req.path || "";
      const isExempt = exemptPaths.some((pattern) =>
        typeof pattern === "string"
          ? path.startsWith(pattern) || path === pattern
          : pattern.test(path),
      );
      if (isExempt) {
        return next();
      }

      const evaluation = evaluateMaintenanceRequest(state, {
        method: req.method,
        clientIp: extractMaintenanceClientIp(req),
        user: (req as any).user,
        apiKey: (req as any).apiKey,
      });

      if (!evaluation.blocked) {
        return next();
      }

      next(
        new AppError(
          state.message || DEFAULT_MAINTENANCE_CONFIG.message,
          503,
          ERROR_CODE.SYSTEM_MAINTENANCE,
        ),
      );
    } catch (err) {
      next(err);
    }
  };
}
