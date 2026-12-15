-- Mục 9: Bổ sung các composite index tối ưu truy vấn hộp thư thông báo, bộ đếm chưa đọc, hàng đợi email và dọn dẹp Zalo link tokens

CREATE INDEX IF NOT EXISTS "notifications_user_id_deleted_at_archived_at_created_at_idx"
  ON "notifications" ("user_id", "deleted_at", "archived_at", "created_at" DESC);

CREATE INDEX IF NOT EXISTS "notifications_user_id_deleted_at_archived_at_channel_status_idx"
  ON "notifications" ("user_id", "deleted_at", "archived_at", "channel", "status");

CREATE INDEX IF NOT EXISTS "email_notifications_status_created_at_idx"
  ON "email_notifications" ("status", "created_at");

CREATE INDEX IF NOT EXISTS "zalo_link_tokens_expires_at_idx"
  ON "zalo_link_tokens" ("expires_at");
