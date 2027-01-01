PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS app_users (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'owner' CHECK(role IN ('owner','manager','staff','viewer')),
 is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS parties (
 id TEXT PRIMARY KEY, party_type TEXT NOT NULL CHECK(party_type IN ('supplier','dealer','customer','sr','capital_provider','other')),
 name TEXT NOT NULL, phone TEXT, address TEXT, opening_balance REAL NOT NULL DEFAULT 0,
 balance_side TEXT NOT NULL DEFAULT 'debit' CHECK(balance_side IN ('debit','credit')),
 notes TEXT, is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS products (
 id TEXT PRIMARY KEY, sku TEXT UNIQUE, name TEXT NOT NULL, unit TEXT NOT NULL DEFAULT 'pcs',
 purchase_price REAL NOT NULL DEFAULT 0 CHECK(purchase_price>=0),
 sale_price REAL NOT NULL DEFAULT 0 CHECK(sale_price>=0),
 reorder_level REAL NOT NULL DEFAULT 0, expiry_date TEXT, is_active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS business_transactions (
 id TEXT PRIMARY KEY, transaction_no TEXT UNIQUE NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('purchase','sale','purchase_return','sales_return')),
 party_id TEXT REFERENCES parties(id), transaction_date TEXT NOT NULL,
 subtotal REAL NOT NULL DEFAULT 0, discount REAL NOT NULL DEFAULT 0,
 total REAL NOT NULL DEFAULT 0, paid REAL NOT NULL DEFAULT 0,
 payment_method TEXT CHECK(payment_method IN ('cash','bank','bkash','nagad','due','other')),
 status TEXT NOT NULL DEFAULT 'posted' CHECK(status IN ('draft','posted','cancelled')),
 notes TEXT, created_by TEXT REFERENCES app_users(id), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS transaction_items (
 id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL REFERENCES business_transactions(id) ON DELETE CASCADE,
 product_id TEXT NOT NULL REFERENCES products(id), quantity REAL NOT NULL CHECK(quantity>0),
 unit_price REAL NOT NULL CHECK(unit_price>=0), unit_cost REAL NOT NULL DEFAULT 0 CHECK(unit_cost>=0),
 line_total REAL NOT NULL CHECK(line_total>=0), returned_quantity REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS stock_movements (
 id TEXT PRIMARY KEY, product_id TEXT NOT NULL REFERENCES products(id),
 movement_date TEXT NOT NULL, movement_type TEXT NOT NULL CHECK(movement_type IN ('opening','purchase','sale','purchase_return','sales_return','damage','expiry','adjustment')),
 quantity_in REAL NOT NULL DEFAULT 0, quantity_out REAL NOT NULL DEFAULT 0,
 unit_cost REAL NOT NULL DEFAULT 0, condition TEXT NOT NULL DEFAULT 'good' CHECK(condition IN ('good','damaged','expired')),
 source_transaction_id TEXT REFERENCES business_transactions(id), notes TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS money_accounts (
 id TEXT PRIMARY KEY, account_type TEXT NOT NULL CHECK(account_type IN ('cash','bank','bkash','nagad','other')),
 name TEXT NOT NULL, opening_balance REAL NOT NULL DEFAULT 0, is_active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS money_transactions (
 id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES money_accounts(id),
 transaction_date TEXT NOT NULL, direction TEXT NOT NULL CHECK(direction IN ('in','out','transfer_in','transfer_out')),
 amount REAL NOT NULL CHECK(amount>0), category TEXT NOT NULL,
 party_id TEXT REFERENCES parties(id), linked_transaction_id TEXT REFERENCES business_transactions(id),
 reference_no TEXT, notes TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS capital_movements (
 id TEXT PRIMARY KEY, provider_id TEXT NOT NULL REFERENCES parties(id),
 movement_date TEXT NOT NULL, movement_type TEXT NOT NULL CHECK(movement_type IN ('capital_in','capital_return','profit_share')),
 amount REAL NOT NULL CHECK(amount>0), money_account_id TEXT REFERENCES money_accounts(id),
 agreement_note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sr_commissions (
 id TEXT PRIMARY KEY, sr_party_id TEXT NOT NULL REFERENCES parties(id),
 linked_transaction_id TEXT REFERENCES business_transactions(id),
 earned_date TEXT NOT NULL, sales_base REAL NOT NULL DEFAULT 0,
 rate_percent REAL NOT NULL DEFAULT 0, earned_amount REAL NOT NULL DEFAULT 0,
 paid_amount REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'earned'
 CHECK(status IN ('earned','part_paid','paid','reversed')), notes TEXT
);
CREATE TABLE IF NOT EXISTS expenses (
 id TEXT PRIMARY KEY, expense_date TEXT NOT NULL, category TEXT NOT NULL,
 description TEXT, amount REAL NOT NULL CHECK(amount>0),
 money_account_id TEXT REFERENCES money_accounts(id), paid_to TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS journal_entries (
 id TEXT PRIMARY KEY, entry_date TEXT NOT NULL, source_type TEXT NOT NULL,
 source_id TEXT, memo TEXT, status TEXT NOT NULL DEFAULT 'posted'
 CHECK(status IN ('draft','posted','reversed')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS journal_lines (
 id TEXT PRIMARY KEY, journal_entry_id TEXT NOT NULL REFERENCES journal_entries(id) ON DELETE CASCADE,
 account_code TEXT NOT NULL, account_name TEXT NOT NULL,
 debit REAL NOT NULL DEFAULT 0 CHECK(debit>=0), credit REAL NOT NULL DEFAULT 0 CHECK(credit>=0),
 party_id TEXT REFERENCES parties(id), product_id TEXT REFERENCES products(id),
 CHECK(NOT(debit>0 AND credit>0))
);
CREATE TABLE IF NOT EXISTS audit_log (
 id TEXT PRIMARY KEY, user_id TEXT REFERENCES app_users(id), action TEXT NOT NULL,
 entity_type TEXT NOT NULL, entity_id TEXT, before_json TEXT, after_json TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_transactions_date ON business_transactions(transaction_date);
CREATE INDEX IF NOT EXISTS idx_transactions_party ON business_transactions(party_id);
CREATE INDEX IF NOT EXISTS idx_stock_product_date ON stock_movements(product_id,movement_date);
CREATE INDEX IF NOT EXISTS idx_money_date ON money_transactions(transaction_date);
CREATE INDEX IF NOT EXISTS idx_commission_sr_date ON sr_commissions(sr_party_id,earned_date);
CREATE INDEX IF NOT EXISTS idx_journal_date ON journal_entries(entry_date);
