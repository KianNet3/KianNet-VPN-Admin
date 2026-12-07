CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY,
  device_secret_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  day_key TEXT NOT NULL,
  used_seconds INTEGER NOT NULL DEFAULT 0,
  session_id TEXT,
  session_started_at INTEGER,
  last_heartbeat_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_devices_disabled ON devices(disabled);
