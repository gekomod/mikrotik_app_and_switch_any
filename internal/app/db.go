package app

import ("database/sql"; "strings")

func Migrate(db *sql.DB) error {
	_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  address TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 8729,
  transport TEXT NOT NULL DEFAULT 'routeros-tls',
  snmp_version TEXT NOT NULL DEFAULT '2c',
  location TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '',
  encrypted_password BLOB,
  tls_skip_verify INTEGER NOT NULL DEFAULT 0,
  model TEXT NOT NULL DEFAULT '',
  routeros_version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unknown',
  last_seen TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(address, port, transport)
);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS monitoring_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  sampled_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  cpu_load INTEGER,
  free_memory INTEGER,
  total_memory INTEGER,
  uptime_seconds INTEGER,
  temperature_c REAL,
  rx_bytes INTEGER,
  tx_bytes INTEGER
);
CREATE INDEX IF NOT EXISTS idx_samples_device_time ON monitoring_samples(device_id, sampled_at DESC);
`)
	if err != nil { return err }
	// Upgrade databases created by earlier releases.
	if _, alterErr := db.Exec("ALTER TABLE devices ADD COLUMN tls_skip_verify INTEGER NOT NULL DEFAULT 0"); alterErr != nil && !strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
		return alterErr
	}
	if _, alterErr := db.Exec("ALTER TABLE devices ADD COLUMN snmp_version TEXT NOT NULL DEFAULT '2c'"); alterErr != nil && !strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") { return alterErr }
	return nil
}
