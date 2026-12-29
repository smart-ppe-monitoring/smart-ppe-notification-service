-- CreateTable
CREATE TABLE "alert_routing_rules" (
    "id" UUID NOT NULL DEFAULT uuid_generate_v7(),
    "name" VARCHAR(150) NOT NULL,
    "description" TEXT,
    "user_id" UUID,
    "site_id" UUID,
    "zone_id" UUID,
    "rule_category" VARCHAR(30),
    "violation_code" VARCHAR(64),
    "min_severity" VARCHAR(20) NOT NULL DEFAULT 'LOW',
    "channels" JSONB NOT NULL DEFAULT '[]',
    "schedules" JSONB NOT NULL DEFAULT '[]',
    "webhook_url" TEXT,
    "webhook_secret_encrypted" TEXT,
    "is_active" BOOLEAN NOT NULL DEFAULT true,
    "priority" INTEGER NOT NULL DEFAULT 0,
    "created_by" UUID,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "alert_routing_rules_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "alert_routing_rules_is_active_site_id_zone_id_idx" ON "alert_routing_rules"("is_active", "site_id", "zone_id");

-- CreateIndex
CREATE INDEX "alert_routing_rules_is_active_rule_category_violation_code_idx" ON "alert_routing_rules"("is_active", "rule_category", "violation_code");

-- CreateIndex
CREATE INDEX "alert_routing_rules_user_id_is_active_idx" ON "alert_routing_rules"("user_id", "is_active");
