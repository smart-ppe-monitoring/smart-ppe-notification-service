import { Counter } from "prom-client";
import { createStructuredLogger } from "./helpers/structured-logger.helper";
import { createServiceMetrics } from "./helpers/metrics.helper";

export const SERVICE_NAME = "notification-service";

export const serviceLogger = createStructuredLogger(SERVICE_NAME);
export const serviceMetrics = createServiceMetrics(SERVICE_NAME);

export const notificationsDispatchedTotal = new Counter({
  name: "ppe_notifications_dispatched_total",
  help: "Total notifications dispatched by notification-service",
  labelNames: ["channel", "status"],
  registers: [serviceMetrics.registry],
});
