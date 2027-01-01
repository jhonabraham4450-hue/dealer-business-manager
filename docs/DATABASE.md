# Database foundation (Cloudflare D1)

Run db/schema.sql against a NEW D1 database created only for Dealer Business Manager. Never point this project at SmartTools BD databases.

The schema separates parties, products, purchase/sales documents, stock movements, cash/bank movements, capital provider movements, S/R commissions, expenses, journal entries and audit history.

Important implementation requirements:
- Post each business transaction and its stock/journal effects atomically in a D1 batch.
- Do not accept client-computed balances as authoritative; calculate from posted ledger rows.
- Enforce balanced journal entries (sum debit = sum credit) in the API before posting.
- Sale: reduce good stock and recognize COGS at the inventory cost method selected for the project.
- Sales return: reverse revenue/receivable and COGS; return to good stock only after inspection, otherwise damaged stock.
- Purchase return: reduce inventory and supplier payable/cash.
- Damage/expiry write-off: reduce sellable stock and debit loss at cost.
- Capital received is not revenue; capital return is not operating expense.
- S/R commission is expensed when earned; later payment reduces commission payable, not expense again.
- Use server-side authentication and authorization before exposing any business data.
- Add migration/versioning before production use.

This is the database design foundation, not a deployed or production-ready accounting API.