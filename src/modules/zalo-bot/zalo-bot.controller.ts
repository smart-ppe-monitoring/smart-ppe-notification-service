import { Request, Response, NextFunction } from "express";
import {
  ZALO_BOT_MODE,
  ZALO_WEBHOOK_SECRET_HEADER,
} from "../../common/constants/notification.constant";
import { envConfig } from "../../config/env.config";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import { SendZaloTestDto, SetZaloWebhookDto } from "./zalo-bot.dto";
import { ZaloBotService, zaloBotService } from "./zalo-bot.service";

export class ZaloBotController {
  private readonly service: ZaloBotService;

  constructor(service?: ZaloBotService) {
    this.service = service || zaloBotService;
  }

  private requireUserId(req: Request): string {
    if (!req.user?.id) {
      throw new AppError("Unauthorized", 401, ERROR_CODE.UNAUTHORIZED);
    }
    return req.user.id;
  }

  verifyWebhookSecret = (req: Request, _res: Response, next: NextFunction) => {
    if (
      envConfig.zaloBot.mode === ZALO_BOT_MODE.DISABLED ||
      envConfig.zaloBot.mode === ZALO_BOT_MODE.POLLING
    ) {
      next(
        new AppError(
          "Zalo Bot webhook is disabled or running in polling mode",
          503,
          ERROR_CODE.SERVICE_UNAVAILABLE,
        ),
      );
      return;
    }

    const incomingSecret = req.headers[ZALO_WEBHOOK_SECRET_HEADER];
    if (!this.service.verifyWebhookSecret(incomingSecret)) {
      next(new AppError("Unauthorized", 403, ERROR_CODE.UNAUTHORIZED));
      return;
    }
    next();
  };

  handleWebhook = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const outcome = await this.service.processUpdate(req.body);
      res.status(200).json({
        ok: true,
        message: "Success",
        data: outcome,
      });
    } catch (error) {
      next(error);
    }
  };

  getStatus = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const data = await this.service.getStatus(this.requireUserId(req));
      res.json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  generateLinkToken = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const data = await this.service.generateLinkToken(this.requireUserId(req));
      res.status(201).json({
        success: true,
        message: "Đã tạo mã liên kết Zalo Bot thành công",
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  unlink = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const data = await this.service.unlinkAccount(this.requireUserId(req));
      res.json({
        success: true,
        message: "Đã hủy liên kết tài khoản Zalo Bot",
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  sendTest = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const dto = (req.body || {}) as SendZaloTestDto;
      const data = await this.service.sendTestMessage(this.requireUserId(req), dto);
      res.json({
        success: true,
        message: "Đã gửi tin nhắn kiểm thử tới Zalo Bot thành công",
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  getAdminInfo = async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const data = await this.service.getAdminBotInfo();
      res.json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  configureWebhook = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const dto = req.body as SetZaloWebhookDto;
      const data = await this.service.configureWebhook(dto);
      res.json({
        success: true,
        message: "Cấu hình Zalo Bot Webhook thành công",
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  removeWebhook = async (_req: Request, res: Response, next: NextFunction) => {
    try {
      const data = await this.service.removeWebhook();
      res.json({
        success: true,
        message: "Đã xóa cấu hình Zalo Bot Webhook",
        data,
      });
    } catch (error) {
      next(error);
    }
  };
}

export const zaloBotController = new ZaloBotController();
