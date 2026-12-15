import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { envSchema } from "../src/config/env.config";

describe("GRP-P0-01: Notification production env & SMTP/CORS harmonization", () => {
  it("validates satellite production env with RS256, INTERNAL_SERVICE_TOKEN, JWT_TEMP_SECRET + CORS_ALLOWED_ORIGINS", () => {
    const parsed = envSchema.safeParse({
      NODE_ENV: "production",
      JWT_ALGORITHM: "RS256",
      NOTIFICATION_DATABASE_URL:
        "postgresql://ppe_notification_user:pass@ppe-postgres:5432/ppe_notification_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
      JWT_TEMP_SECRET: "t".repeat(32),
      SMTP_HOST: "smtp.example.com",
      SMTP_PORT: "465",
      SMTP_SECURE: "true",
    });

    assert.equal(parsed.success, true);
    if (parsed.success) {
      assert.equal(parsed.data.REDIS_PORT, 6379);
      assert.equal(parsed.data.SMTP_PORT, 465);
    }
  });

  it("rejects production when JWT_ALGORITHM is HS256 or INTERNAL_SERVICE_TOKEN is missing", () => {
    const parsedHs = envSchema.safeParse({
      NODE_ENV: "production",
      JWT_ALGORITHM: "HS256",
      NOTIFICATION_DATABASE_URL:
        "postgresql://ppe_notification_user:pass@ppe-postgres:5432/ppe_notification_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      INTERNAL_SERVICE_TOKEN: "i".repeat(32),
      JWT_TEMP_SECRET: "t".repeat(32),
    });
    assert.equal(parsedHs.success, false);

    const parsedNoInternal = envSchema.safeParse({
      NODE_ENV: "production",
      JWT_ALGORITHM: "RS256",
      NOTIFICATION_DATABASE_URL:
        "postgresql://ppe_notification_user:pass@ppe-postgres:5432/ppe_notification_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
      JWT_TEMP_SECRET: "t".repeat(32),
    });
    assert.equal(parsedNoInternal.success, false);
  });

  it("rejects production when both JWT_TEMP_SECRET and JWT_ACCESS_SECRET are missing or default", () => {
    const parsed = envSchema.safeParse({
      NODE_ENV: "production",
      NOTIFICATION_DATABASE_URL:
        "postgresql://ppe_notification_user:pass@ppe-postgres:5432/ppe_notification_db",
      CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
      AUTH_JWKS_URL: "http://identity-service:9999/.well-known/jwks.json",
    });

    assert.equal(parsed.success, false);
  });
});
