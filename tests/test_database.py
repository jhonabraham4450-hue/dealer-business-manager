import sqlite3
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DatabaseSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = sqlite3.connect(":memory:")
        cls.db.execute("PRAGMA foreign_keys = ON")
        cls.db.executescript((ROOT / "db/schema.sql").read_text(encoding="utf-8"))
        cls.db.executescript((ROOT / "db/migrations/0002_auth_and_operations.sql").read_text(encoding="utf-8"))

    def test_schema_and_migration_create_required_tables(self):
        tables = {row[0] for row in self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        required = {
            "app_users", "auth_sessions", "parties", "products",
            "business_transactions", "transaction_items", "stock_movements",
            "money_accounts", "money_transactions", "capital_movements",
            "sr_commissions", "expenses", "journal_entries", "journal_lines",
            "audit_log", "warranty_records", "other_income", "deleted_records",
            "period_closings", "notifications",
        }
        self.assertTrue(required.issubset(tables), required - tables)

    def test_foreign_keys_are_enforced(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO transaction_items(id,transaction_id,product_id,quantity,unit_price,line_total) VALUES('i','missing','missing',1,1,1)"
            )

    def test_stock_movements_support_good_and_damaged_separation(self):
        self.db.execute(
            "INSERT INTO products(id,name) VALUES('p1','Test product')"
        )
        self.db.executemany(
            """INSERT INTO stock_movements
            (id,product_id,movement_date,movement_type,quantity_in,quantity_out,unit_cost,condition)
            VALUES(?,?,?,?,?,?,?,?)""",
            [
                ("open", "p1", "2027-01-01", "opening", 20, 0, 50, "good"),
                ("damage-out", "p1", "2027-01-01", "damage", 0, 3, 50, "good"),
                ("damage-in", "p1", "2027-01-01", "damage", 3, 0, 50, "damaged"),
            ],
        )
        good = self.db.execute(
            "SELECT COALESCE(SUM(quantity_in-quantity_out),0) FROM stock_movements WHERE product_id='p1' AND condition='good'"
        ).fetchone()[0]
        damaged = self.db.execute(
            "SELECT COALESCE(SUM(quantity_in-quantity_out),0) FROM stock_movements WHERE product_id='p1' AND condition='damaged'"
        ).fetchone()[0]
        self.assertEqual(good, 17)
        self.assertEqual(damaged, 3)

    def test_weighted_average_stock_value_after_purchase_and_sale(self):
        self.db.execute("INSERT INTO products(id,name) VALUES('p2','Weighted item')")
        self.db.executemany(
            """INSERT INTO stock_movements
            (id,product_id,movement_date,movement_type,quantity_in,quantity_out,unit_cost,condition)
            VALUES(?,?,?,?,?,?,?,?)""",
            [
                ("p2-open", "p2", "2027-01-01", "opening", 10, 0, 40, "good"),
                ("p2-buy", "p2", "2027-01-02", "purchase", 10, 0, 60, "good"),
                ("p2-sell", "p2", "2027-01-03", "sale", 0, 5, 50, "good"),
            ],
        )
        quantity, value = self.db.execute(
            """SELECT SUM(quantity_in-quantity_out),
                      SUM((quantity_in-quantity_out)*unit_cost)
               FROM stock_movements WHERE product_id='p2' AND condition='good'"""
        ).fetchone()
        self.assertEqual(quantity, 15)
        self.assertEqual(value, 750)
        self.assertAlmostEqual(value / quantity, 50)

    def test_journal_entry_can_be_checked_for_balanced_totals(self):
        self.db.execute(
            "INSERT INTO journal_entries(id,entry_date,source_type) VALUES('j-balanced','2027-01-01','test')"
        )
        self.db.executemany(
            """INSERT INTO journal_lines
            (id,journal_entry_id,account_code,account_name,debit,credit)
            VALUES(?,?,?,?,?,?)""",
            [
                ("debit-line", "j-balanced", "1200", "Inventory", 250, 0),
                ("credit-line", "j-balanced", "2100", "Payable", 0, 250),
            ],
        )
        debit, credit = self.db.execute(
            "SELECT SUM(debit),SUM(credit) FROM journal_lines WHERE journal_entry_id='j-balanced'"
        ).fetchone()
        self.assertEqual(debit, credit)

    def test_journal_lines_reject_negative_or_two_sided_amounts(self):
        self.db.execute(
            "INSERT INTO journal_entries(id,entry_date,source_type) VALUES('j1','2027-01-01','test')"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES('l1','j1','1000','Cash',10,10)"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO journal_lines(id,journal_entry_id,account_code,account_name,debit,credit) VALUES('l2','j1','1000','Cash',-1,0)"
            )

    def test_period_closing_prevents_duplicate_periods(self):
        self.db.execute(
            "INSERT INTO period_closings(id,period_type,period_key) VALUES('c1','month','2027-01')"
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "INSERT INTO period_closings(id,period_type,period_key) VALUES('c2','month','2027-01')"
            )


if __name__ == "__main__":
    unittest.main()
