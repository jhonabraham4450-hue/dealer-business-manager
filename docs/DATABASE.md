# Database and accounting implementation

Apply the initial schema from `db/schema.sql` and then `db/migrations/0002_auth_and_operations.sql` to the isolated D1 database `dealer-business-manager-db`.

## Runtime binding
- Worker binding variable: `DB`
- Database name: `dealer-business-manager-db`
- Worker routes API calls under `/api/*`; static assets are served through `ASSETS`.

## Implemented posting logic
- Each purchase/sale/return posts its transaction, item rows, stock movements and journal entry in one D1 batch.
- Stock availability is checked before posting. Current cost method is weighted average.
- Purchase discount is allocated across received stock cost.
- Sale reduces good stock and posts COGS.
- Sales return restores stock and reverses COGS; the user can mark returned stock damaged.
- Purchase return reduces inventory and supplier balance.
- Damage/expiry write-off reduces good stock and posts a loss.
- Supplier payment and dealer collection update the invoice's paid amount and money account.
- Cash/bank transfers create matching transfer-out and transfer-in rows.
- Capital movements use a separate capital ledger, not sales revenue.
- S/R commission is expensed when earned; payment debits commission payable.
- Expense and other-income postings create matching journal and money rows.

## Authentication
- First owner account can be created only while app_users is empty.
- Passwords are PBKDF2-SHA256 salted hashes.
- Session tokens are stored as SHA-256 hashes and sent in HttpOnly, Secure, SameSite=Strict cookies.
- All business API routes require a valid session.

## Reports
- P&L summary supports current month/year date filters.
- Balance sheet snapshot includes cash/bank, receivables, good stock, supplier payables and commission payable.
- Party ledger endpoint returns that party's transactions, capital and commission records.
- JSON export excludes password hashes and auth session tokens.

## Remaining safeguards before real-money production
- Add transaction reversal/credit-note workflow and immutable period close.
- Improve concurrent stock validation for simultaneous posting.
- Reconcile party opening balances and capital-provider classification (liability/equity) against signed agreements.
- Complete multi-line invoice entry, role-based staff access, restore/import validation and full audit UI.
- Validate every scenario against real invoices and actual bank/cash statements before live use.
