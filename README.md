# Dealer Business Manager

Standalone Bengali-first dealer business management website for purchase, sales, stock, party ledgers and accounting.

## Isolation
- Separate GitHub repository, Cloudflare Worker and D1 database.
- D1 binding: `DB` -> `dealer-business-manager-db`.
- This project must never use SmartTools BD resources or customer data.

## Implemented foundation
- Responsive Bengali dashboard and module navigation.
- D1-backed Worker API with first-owner setup and login.
- Password hashing (PBKDF2), hashed session tokens and HttpOnly/Secure/SameSite cookie.
- Party and product records, opening stock, purchase/sales and return posting.
- Weighted-average stock costing; purchase discount allocated into inventory cost.
- Cash/bank/mobile-money accounts, account transfers, later collections and supplier payments.
- Expenses, other income, capital provider movements, S/R commission accrual and payments.
- Stock damage/expiry write-off, expiry tracking and warranty records.
- Party statements, monthly/yearly period P&L summaries, balance sheet snapshot and JSON export.
- Double-entry journal rows for core postings and audit log.

## Accounting rules
- Unsold inventory remains an asset; purchases are not automatically operating expenses.
- Cost of goods sold is recognized when products are sold, using weighted-average cost.
- Purchase discounts reduce inventory unit cost.
- Sales returns reverse revenue and COGS; damaged returns are separated from good stock.
- Capital received is not revenue; capital returned is not an operating expense.
- S/R commission is expensed when earned; payment reduces commission payable, not expense again.
- Transfers between cash/bank accounts do not create income or expenses.

## Setup
1. Apply `db/schema.sql` to the new D1 database.
2. Apply `db/migrations/0002_auth_and_operations.sql`.
3. Deploy the Worker using the repository's Cloudflare Pages/Workers Git integration.
4. Open the site and create the first Owner account (email + 10+ character password).
5. Create Cash and Bank accounts, then add suppliers, dealers, S/Rs and products.

## Important
This is an actively built first functional milestone, not yet a certified accounting product. Before live financial use, test all transaction scenarios, reconcile opening balances, verify return and settlement workflows, implement transaction reversal/period lock and complete role management. Keep regular exports and backups.
