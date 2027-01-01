PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS auth_sessions (
 id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
 token_hash TEXT NOT NULL UNIQUE,
 expires_at TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sessions_token ON auth_sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON auth_sessions(expires_at);

CREATE TABLE IF NOT EXISTS app_settings (
 setting_key TEXT PRIMARY KEY,
 setting_value TEXT NOT NULL,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS warranty_records (
 id TEXT PRIMARY KEY,
 product_id TEXT REFERENCES products(id),
 party_id TEXT REFERENCES parties(id),
 serial_no TEXT,
 start_date TEXT NOT NULL,
 end_date TEXT NOT NULL,
 details TEXT,
 status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','claimed','expired','closed')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS other_income (
 id TEXT PRIMARY KEY,
 income_date TEXT NOT NULL,
 category TEXT NOT NULL,
 description TEXT,
 amount REAL NOT NULL CHECK(amount>0),
 money_account_id TEXT REFERENCES money_accounts(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS deleted_records (
 id TEXT PRIMARY KEY,
 entity_type TEXT NOT NULL,
 entity_id TEXT NOT NULL,
 record_json TEXT NOT NULL,
 deleted_by TEXT REFERENCES app_users(id),
 deleted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 restored_at TEXT
);
CREATE TABLE IF NOT EXISTS period_closings (
 id TEXT PRIMARY KEY,
 period_type TEXT NOT NULL CHECK(period_type IN ('month','year')),
 period_key TEXT NOT NULL UNIQUE,
 closed_by TEXT REFERENCES app_users(id),
 closed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 notes TEXT
);
CREATE TABLE IF NOT EXISTS notifications (
 id TEXT PRIMARY KEY,
 title TEXT NOT NULL,
 body TEXT,
 is_read INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
