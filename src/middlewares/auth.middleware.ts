import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { jwtConfig } from "../config/jwt.config";
import { AppError } from "../common/errors/app-error";
import { ERROR_CODE } from "../common/errors/error-code";
import { JWT_PURPOSE, JWT_ALGORITHM } from "../common/constants/jwt.constant";
import { isUuid } from "../common/helpers/uuid.helper";
import { defaultJwksResolver } from "../common/helpers/jwks.helper";
import {
  isTokenRevoked,
  registerRevocationRedisProvider,
} from "../common/helpers/token-revocation.helper";
import { getSharedRateLimitRedisClient } from "./rate-limit.middleware";

registerRevocationRedisProvider(getSharedRateLimitRedisClient);

/**
 * SEC-39: Danh sách các endpoint stream hợp lệ được phép nhận query ticket / token.
 * Tuyệt đối không dùng hậu tố lỏng lẻo cleanPath.endsWith('/stream') để tránh rò rỉ token qua URL ở các route khác (như /templates/:code).
 */
export const ALLOWED_STREAM_ENDPOINTS = new Set([
  "/api/v1/notifications/stream",
  "/notifications/stream",
  "/stream",
]);

export function isStreamEndpoint(req: Request): boolean {
  const path = req.path || "";
  const originalUrl = (req.originalUrl || "").split("?")[0];
  const baseUrl = req.baseUrl || "";
  const combined = (baseUrl + path).split("?")[0];

  return (
    ALLOWED_STREAM_ENDPOINTS.has(combined) ||
    ALLOWED_STREAM_ENDPOINTS.has(originalUrl) ||
    ALLOWED_STREAM_ENDPOINTS.has(path)
  );
}

export function extractTokenFromRequest(req: Request): string | undefined {
  // SEC-28: Ưu tiên header Authorization: Bearer tường minh trước cookie ambient (tránh cookie cũ sau refresh gây 401)
  const authHeader = req.headers?.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    return authHeader.split(" ")[1];
  }

  // Chỉ endpoint SSE stream mới được đọc ticket ngắn hạn qua query (EventSource không gửi được header)
  if (isStreamEndpoint(req)) {
    const queryToken = req.query?.ticket || req.query?.token;
    if (typeof queryToken === "string" && queryToken) {
      return queryToken;
    }
  }

  const cookieToken = req.cookies?.accessToken;
  return typeof cookieToken === "string" && cookieToken ? cookieToken : undefined;
}

export async function authMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const isAllowedQueryToken = isStreamEndpoint(req);

  if (!isAllowedQueryToken && (req.query?.token || req.query?.ticket)) {
    next(
      new AppError(
        "Không được phép truyền token xác thực qua query string trên API thông thường để tránh rò rỉ qua log và browser history",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      ),
    );
    return;
  }

  const token = extractTokenFromRequest(req);

  if (!token) {
    next(new AppError("Unauthorized", 401, ERROR_CODE.UNAUTHORIZED));
    return;
  }

  const isStreamPath = isAllowedQueryToken;

  try {
    let payload: any;
    if (isStreamPath && jwtConfig.tempSecret) {
      try {
        const candidate = jwt.verify(token, jwtConfig.tempSecret, {
          algorithms: [JWT_ALGORITHM.HS256],
        }) as any;
        if (candidate?.purpose === JWT_PURPOSE.SSE_STREAM_TICKET) {
          payload = candidate;
        }
      } catch {
        // Fallback to standard RS256 token verification below
      }
    }

    if (!payload) {
      const decoded = jwt.decode(token, { complete: true });
      if (!decoded || typeof decoded !== "object" || !decoded.header) {
        next(new AppError("Token không hợp lệ", 401, ERROR_CODE.UNAUTHORIZED));
        return;
      }

      const { alg, kid } = decoded.header;
      if (alg !== JWT_ALGORITHM.RS256) {
        next(
          new AppError(
            `Thuật toán '${alg}' không được chấp nhận. Hệ thống chỉ hỗ trợ RS256.`,
            401,
            ERROR_CODE.UNAUTHORIZED,
          ),
        );
        return;
      }

      const jwksUri = (jwtConfig as any).authJwksUrl as string | undefined;
      if (!jwtConfig.publicKey && !jwksUri) {
        next(
          new AppError(
            "Cấu hình khóa công khai RS256 chưa sẵn sàng",
            500,
            ERROR_CODE.INTERNAL_SERVER_ERROR,
          ),
        );
        return;
      }

      const kidStr = typeof kid === "string" ? kid : undefined;
      if (jwtConfig.publicKey) {
        try {
          payload = jwt.verify(token, jwtConfig.publicKey, {
            algorithms: [JWT_ALGORITHM.RS256],
          });
        } catch (verifyErr: any) {
          const errName = verifyErr?.name;
          const canRetryJwks =
            errName !== "TokenExpiredError" && errName !== "NotBeforeError";
          if (canRetryJwks && kidStr && jwksUri) {
            const refreshedKey = await defaultJwksResolver.resolveKey(
              jwksUri,
              kidStr,
              true,
            );
            payload = jwt.verify(token, refreshedKey, {
              algorithms: [JWT_ALGORITHM.RS256],
            });
          } else {
            throw verifyErr;
          }
        }
      } else if (jwksUri) {
        const resolvedKey = await defaultJwksResolver.resolveKey(jwksUri, kidStr);
        payload = jwt.verify(token, resolvedKey, {
          algorithms: [JWT_ALGORITHM.RS256],
        });
      }
    }

    if (!payload || typeof payload !== "object") {
      next(new AppError("Token không hợp lệ", 401, ERROR_CODE.UNAUTHORIZED));
      return;
    }

    // SEC: Token SSE ticket chỉ được dùng cho /stream, tuyệt đối không được dùng cho route khác
    if (
      payload.purpose === JWT_PURPOSE.SSE_STREAM_TICKET &&
      !isStreamPath
    ) {
      next(
        new AppError(
          "SSE Stream Ticket chỉ dùng cho kết nối SSE stream",
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    // SEC-02: Fail-closed mục đích token - chặn 2FA/temp hoặc token thiếu purpose truy cập tài nguyên bảo vệ
    if (
      payload.purpose === JWT_PURPOSE.TWO_FACTOR ||
      payload.type === "TEMP" ||
      !payload.purpose ||
      (payload.purpose !== JWT_PURPOSE.ACCESS &&
        !(isStreamPath && payload.purpose === JWT_PURPOSE.SSE_STREAM_TICKET))
    ) {
      next(
        new AppError(
          "Token không hợp lệ để truy cập tài nguyên được bảo vệ",
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    // SEC-08: Chặn token có cờ mustChangePassword truy cập satellite services
    if (
      payload.mustChangePassword === true ||
      payload.mustChangePassword === "true"
    ) {
      next(
        new AppError(
          "Bạn bắt buộc phải đổi mật khẩu trước khi thực hiện các thao tác khác trên hệ thống",
          403,
          ERROR_CODE.FORBIDDEN,
        ),
      );
      return;
    }

    // SEC-19: Kiểm tra định dạng UUID chuẩn để tránh lỗi 22P02 hoặc undefined làm rỗng WHERE Prisma
    const rawUserId = payload.id || payload.sub;
    if (!rawUserId || !isUuid(rawUserId)) {
      next(
        new AppError(
          "Token không hợp lệ: định danh người dùng phải là UUID chuẩn",
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    // Immediate Redis revocation check for Access Tokens (skip short-lived SSE tickets; fail-open on Redis error)
    if (
      payload.purpose !== JWT_PURPOSE.SSE_STREAM_TICKET &&
      (await isTokenRevoked(
        {
          userId: rawUserId,
          roleId: payload.roleId,
          iat: payload.iat,
        },
        getSharedRateLimitRedisClient(),
      ))
    ) {
      next(
        new AppError(
          "Phiên đăng nhập hoặc quyền hạn đã bị thu hồi",
          401,
          ERROR_CODE.TOKEN_REVOKED,
        ),
      );
      return;
    }

    req.user = {
      id: rawUserId,
      email: payload.email,
      role: payload.role,
      roleId: payload.roleId,
      siteId: typeof payload.siteId === "string" ? payload.siteId : undefined,
      siteIds: Array.isArray(payload.siteIds)
        ? payload.siteIds.filter((s: unknown): s is string => typeof s === "string")
        : undefined,
      permissions: Array.isArray(payload.permissions)
        ? payload.permissions
        : undefined,
    };

    next();
  } catch (error) {
    if (error instanceof AppError) {
      next(error);
      return;
    }
    next(new AppError("Token xác thực không hợp lệ hoặc đã hết hạn", 401, ERROR_CODE.UNAUTHORIZED));
  }
}
