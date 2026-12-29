import { INotificationChannelProvider } from "./channel-provider.interface";

export class ChannelProviderRegistry {
  private readonly providers = new Map<string, INotificationChannelProvider>();

  private normalizeChannel(channel: string): string {
    return channel.trim().toUpperCase();
  }

  register(provider: INotificationChannelProvider): this {
    if (!provider || !provider.channel || !provider.channel.trim()) {
      throw new Error("Channel provider must define a non-empty channel name");
    }
    const key = this.normalizeChannel(provider.channel);
    this.providers.set(key, provider);
    return this;
  }

  unregister(channel: string): boolean {
    if (!channel || typeof channel !== "string") return false;
    return this.providers.delete(this.normalizeChannel(channel));
  }

  get(channel: string): INotificationChannelProvider | undefined {
    if (!channel || typeof channel !== "string") return undefined;
    return this.providers.get(this.normalizeChannel(channel));
  }

  has(channel: string): boolean {
    if (!channel || typeof channel !== "string") return false;
    return this.providers.has(this.normalizeChannel(channel));
  }

  listChannels(): string[] {
    return Array.from(this.providers.keys());
  }

  getAll(): INotificationChannelProvider[] {
    return Array.from(this.providers.values());
  }
}

export const channelProviderRegistry = new ChannelProviderRegistry();
