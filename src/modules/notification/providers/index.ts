export * from "./channel-provider.interface";
export * from "./channel-provider.registry";
export * from "./in-app.provider";
export * from "./email.provider";
export * from "./zalo-bot.provider";
export * from "./webhook.provider";

import { NOTIFICATION_CHANNEL } from "../../../common/constants/notification.constant";
import { ChannelProviderRegistry, channelProviderRegistry } from "./channel-provider.registry";
import { EmailChannelProvider } from "./email.provider";
import { InAppChannelProvider } from "./in-app.provider";
import { WebhookChannelProvider, WebhookChannelProviderOptions } from "./webhook.provider";
import { ZaloBotChannelClient, ZaloBotChannelProvider } from "./zalo-bot.provider";
import type { EmailTemplateService } from "../../../common/services/email-template.service";
import type { MailService } from "../../../common/services/mail.service";
import type { SseManagerService } from "../../../common/services/sse-manager.service";
import type { SystemConfigCacheService } from "../../../common/services/system-config-cache.service";
import { zaloBotService } from "../../zalo-bot/zalo-bot.service";

export interface BuiltinChannelProviderDeps {
  sse?: Pick<SseManagerService, "sendToUser">;
  mail?: Pick<MailService, "sendPpeViolationAlertEmail" | "sendRaw">;
  emailTemplateService?: Pick<EmailTemplateService, "baseLayout">;
  zaloBot?: ZaloBotChannelClient;
  systemConfigCache?: Pick<SystemConfigCacheService, "isFeatureEnabled">;
  webhookOptions?: WebhookChannelProviderOptions;
}

export function createDefaultChannelProviderRegistry(
  deps: BuiltinChannelProviderDeps = {},
): ChannelProviderRegistry {
  const registry = new ChannelProviderRegistry();
  registry.register(
    new InAppChannelProvider(deps.sse, NOTIFICATION_CHANNEL.IN_APP),
  );
  registry.register(
    new InAppChannelProvider(deps.sse, NOTIFICATION_CHANNEL.WEB),
  );
  registry.register(
    new EmailChannelProvider(deps.mail, deps.emailTemplateService),
  );
  registry.register(
    new ZaloBotChannelProvider(deps.zaloBot || zaloBotService),
  );
  registry.register(
    new WebhookChannelProvider({
      systemConfigCache: deps.systemConfigCache,
      ...(deps.webhookOptions || {}),
    }),
  );
  return registry;
}

// Khởi tạo sẵn các built-in providers trên singleton registry
for (const provider of createDefaultChannelProviderRegistry().getAll()) {
  channelProviderRegistry.register(provider);
}
