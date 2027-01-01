# Dealer Business Manager

Standalone Bengali-first dealer business management website.

## Separation
This repository, future hosting project, database, authentication and business data are completely separate from SmartTools BD.

## Current milestone
Responsive dashboard shell and module navigation. This is a UI foundation only. Transactions, authentication, persistent cloud storage, accounting reports and backups are not active yet.

## Planned modules
Purchase and sales ledgers; supplier, dealer, customer and S/R ledgers; stock movements (purchase, sales, returns, damage, expiry); cash and bank books; Capital Provider ledger; S/R Commission; expenses; monthly/yearly statements; P&L, balance sheet, cash flow; invoices, roles, audit trail and backup/export.

## Accounting rules
Unsold inventory remains an asset. Purchases are not automatically treated as expenses. Cost of goods sold is recognized on sale. Capital received is not revenue; capital returned is not an operating expense. Returns and damaged goods update stock and accounts without double counting.

## Preview
Open index.html in a browser. Cloud database/API and authentication are not configured yet.
