# smart-ppe-notification-service

Real-time alert delivery via a **Channel Provider Plugin** architecture (`IN_APP` SSE, `EMAIL` BullMQ, `ZALO_BOT`, `WEBHOOK`) and dynamic Alert Routing (`:8889` · `ppe_notification_db`) for **Smart PPE Monitoring**.

> Part of [`smart-ppe-monitoring`](https://github.com/smart-ppe-monitoring). See [`smart-ppe-infra`](https://github.com/smart-ppe-monitoring/smart-ppe-infra) ([Vietnamese overview](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/README.vi.md)) and [ADR-005: Defense-in-Depth Security Hardening](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/docs/adr/005-defense-in-depth-security-hardening.md).

## Ownership & Responsibilities

- **Port / Database:** `:8889` · PostgreSQL 16 (`ppe_notification_db`, Prisma ORM, native UUIDv7 PKs) + Redis/BullMQ
- **Channel Provider Plugins:** Unified interface isolating `IN_APP` (SSE with short-lived stream tickets), `EMAIL` (queued SMTP), `ZALO_BOT`, and `WEBHOOK` delivery providers so new channels plug in without modifying core orchestration.
- **Alert Routing & Dynamic Templates:** Routes alerts by rule/event category, severity, zone, and shift/time window using dynamic template interpolation.
- **SSRF Protection:** Outbound webhooks validate DNS resolution against private/loopback/link-local IPv4 & IPv6 ranges and pin the TCP socket IP (`createPinnedFetcher`) to defeat TOCTOU DNS rebinding.
- **Auth & Architecture:** Offline RS256 JWKS verification + Redis revocation check; 5-layer module layout.

## Local Setup & Verification

```bash
pnpm install
cp .env.example .env
pnpm run prisma:generate
pnpm run db:migrate:deploy
pnpm dev
```

```bash
pnpm exec tsc --noEmit
pnpm run build
pnpm test
```
