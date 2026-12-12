# OBEKTIKA — Commission module rollout

The commission feature is additive and uses the existing API and PostgreSQL database. The migrations below are release artifacts only; do not run them against production until the release is approved, a database backup is verified, and the hosting/data-localization checks are complete.

> **Migration safety:** this commission-specific sequence includes historical transition migrations from the retired customer-payment-gated and two-installment model. The current operating model is defined in the section below and is the only active business rule. The final transition removes the 8% customer-advance constraint. Legacy payout-tranche guards remain attached only to the historical `commission_payments` table; the current API rejects legacy payout writes and the new settlement ledgers do not use first/second tranches. Do not treat those legacy triggers as current commission policy. The repository does not record which migrations have already been applied to the live database; inspect the actual PostgreSQL schema first and apply only missing migrations. Use `backend/migrations/inspect-current-state.sql` as a read-only object inventory, then reconcile its results with the exact migration definitions and existing data. It is not a migration ledger and cannot by itself prove the application history. Never execute this sequence blindly or automatically. Document-registry and email-identity migrations are listed separately in `backend/README.md`.

## Historical commission migration sequence — reference only

> **Do not execute the numbered sequence below as a production runbook.** It deliberately documents transitional migrations from the retired customer-advance and two-installment model, including the temporary 8% customer-advance constraint. Those intermediate rules are not current OBEKTIKA policy. The final model uses company-to-platform commission receipts and separate partner distributions; customer payments are not commission gates. Before any database operation, reconcile the exact live schema, data and applied-migration evidence against all 42 migration files. `inspect-current-state.sql` is read-only and cannot prove migration history. No production migration is authorized by this document. The sequence below is retained only to explain historical dependencies; do not copy/paste or run it against a live database.

1. Historical prerequisite: identify the PostgreSQL database connected to the intended API service; do not assume a dashboard or environment is production without verification.
2. Open its SQL/query console.
3. If the commission tables do not exist yet, run `backend/migrations/2026-12-08-commission-split.sql` first.
4. Run `backend/migrations/20261209_lead_contract_clearance.sql` after the initial commission-split migration. It creates the `lead_contract_clearances` table required to verify both signed agreements before company disclosure, and normalizes the commission-term constraints before the partner-residual formula migration.
5. Run `backend/migrations/2026-12-08-approved-estimate-contract-base.sql` to synchronize existing contract amounts with their approved commission estimates. Review the commented preview query first.
6. Run `backend/migrations/20261209_commission_partner_1_3_admin_residual.sql` to migrate the historical commission formula and allocate the pool remainder to the platform.
7. Run `backend/migrations/20261210_platform_remainder_commission.sql` if it has not already been applied.
8. Run `backend/migrations/20261210_user_notifications.sql` if it has not already been applied.
9. Run `backend/migrations/20261210_customer_advance_minimum_8_percent.sql` to raise any existing advance threshold below 8% and add the database constraint.
10. Run `backend/migrations/2026-12-09-admin-leads-commission-repair.sql` if its objects are not already present. It creates the `company_deal_reports` and `verified_payments` base tables required by the following report/payment integrity guards; it requires the existing baseline `users`, `partners`, `companies`, `leads` and `audit_log` schema. Review its additive DDL and backup before applying.
11. Run `backend/migrations/20261212_commission_terms_lock_after_customer_payment.sql` to enforce database-level immutability after customer payments or recorded milestones. It does not rewrite existing financial data.
12. Run `backend/migrations/20261213_verified_payment_integrity_guard.sql` to enforce report ownership, report confirmation, reference presence, and report/contract payment caps for every new verified payment. Existing payment history is not rewritten.
13. Run `backend/migrations/20261215_lead_contract_amount_guard.sql` to prevent the canonical contract amount from diverging from the approved estimate.
14. Run `backend/migrations/20261216_company_report_review_guard.sql` to make submitted report facts immutable and prevent a reviewed report from being reclassified.
15. Run `backend/migrations/20261217_partner_installment_sequence_guard.sql` to enforce the partner first/second installment sequence and partner ownership at the database layer.
16. Run `backend/migrations/20261219_commission_payout_integrity_guard.sql` to enforce payout eligibility, exact installment amounts, signed/accepted milestone dates, verified customer-payment thresholds, and an initial payout-date rule. Step 17 supersedes that date rule so actual historical transfers can be entered later while future dates remain blocked. Existing payout history is not modified.
17. Run `backend/migrations/20261223_commission_payout_actual_date_guard.sql` to reject future-dated commission payouts while allowing an administrator to enter the actual historical bank-transfer date later. The immutable `recorded_at` field preserves the entry timestamp; existing payout history is not modified.
18. Run `backend/migrations/20261224_company_report_single_contract_base_guard.sql` to require company reports to use one amount for the approved estimate and main contract, and to reject direct-SQL attempts to change that amount. Existing report history is not rewritten.
19. Run `backend/migrations/20261226_commission_terms_lock_after_company_report.sql` to freeze the approved estimate and commission split once the company submits any financial report. Reports containing only a contact note do not lock terms; existing reports are not rewritten.
20. Run `backend/migrations/20261229_company_commission_settlement_ledgers.sql` to add immutable records of the full commission pool received from the construction company and separate partner distributions by OBEKTIKA. This is additive; existing customer receipts and legacy commission payout history are preserved.
21. Run `backend/migrations/20261230_remove_customer_advance_commission_gate.sql` after the settlement ledger migration to remove the obsolete 8% customer advance minimum.
22. Run `backend/migrations/20261231_commission_pool_5_8.sql` after the commission formula and settlement migrations to enforce the approved 5–8% total pool range. This validates the constraint and does not rewrite financial records.
23. Confirm each statement completes successfully. Do not drop or recreate existing tables.
24. Redeploy/restart the API service only as part of the approved release.

## Legacy transition model — historical migration context only

The migration chain below contains compatibility steps from the retired customer-payment-gated and two-installment model. They may be required to bring an older database through the historical schema transitions, but those rules are **not current OBEKTIKA policy**. The final active model is defined below and supersedes all historical customer-advance, customer-payment and tranche gates. Never stop the migration sequence at an intermediate legacy state. Do not run any migration until the actual database schema and already-applied changes have been inspected.

## Current OBEKTIKA commission and customer-payment rules

- The administrator-approved estimate is the amount of the main contract and the sole commission base. Additional work outside the approved estimate is excluded.
- The total agreed commission pool is 5–8% of the approved estimate.
- The partner's entitlement is 1–3% of the approved estimate.
- The construction company transfers the full commission pool to OBEKTIKA.
- OBEKTIKA records the actual company-to-platform receipt and separately records the partner distribution actually paid by the platform. Partner distributions cannot exceed either the partner entitlement or the funds received from the company.
- Customer payments are made directly between the customer and the construction company. They are not processed, received, verified, reconciled or used as a gate for OBEKTIKA commission receipts or partner distributions.
- There is no active 8% customer-advance gate and no active 50/50 partner-installment schedule. The old customer-payment and two-tranche tables remain only for historical reads/reconciliation.
- The partner-facing API exposes only the partner's own entitlement, actual distributions and remaining amount. It does not expose the confidential total pool or the platform remainder.

## Legacy company-report and customer-payment reconciliation — historical records only

The following describes the retained legacy customer-payment reconciliation subsystem. It is not part of the current OBEKTIKA commission operating model and must not be used to calculate, authorize, delay or reconcile company-to-platform commission receipts or partner distributions. New company reports in the current workflow record the approved estimate/main-contract amount and work-progress facts; the company cabinet does not submit customer payment amounts or dates.

For historical records only, the administrator finance ledger groups immutable legacy company reports by review status (pending_review, confirmed, disputed). Reported amounts are claims, not receipts. Only verified legacy payment rows attached to confirmed reports count as historical customer cash received. The outstanding unverified legacy claim amount is calculated as pending claims + disputed claims + any confirmed claim balance not yet covered by verified receipts; it is not calculated by subtracting all verified receipts from every report indiscriminately. Historical verified receipts remain checked against confirmed report totals and the approved contract cap. The unique company_id/reference_hash constraint prevents the same historical bank reference from being registered under a second report for the same company.


## OBEKTIKA company commission settlement — current agreed model

The company pays the **entire 5–8% commission pool to OBEKTIKA**. The platform records that incoming commission separately from all customer payments. The administrator then records actual partner distributions within the partner's agreed 1–3% entitlement; the remaining received amount is retained by the platform.

Customer payments are made directly by the customer to the construction company. They are not processed, received, reconciled, or used as payment gates by OBEKTIKA's new commission-settlement model.

Migration `20261229_company_commission_settlement_ledgers.sql` adds:
- `company_commission_receipts`: actual commission received from the construction company;
- `partner_commission_distributions`: actual partner transfers made by OBEKTIKA;
- `company_commission_balance_by_lead`: read-only due/received/outstanding and partner/platform distribution summary.

This migration is a protected additive storage layer. The active admin and partner APIs now use these ledgers; legacy customer-receipt, milestone and old payout write endpoints return HTTP 410. Legacy tables remain for historical reads and are not deleted. Apply the migration and the following customer-advance removal migration only through the approved release.


# Current OBEKTIKA operating model — supersedes legacy customer-payment rules above

The operational model is now:
1. The construction company owes and transfers the full agreed commission pool (5–8% of the approved estimate) directly to OBEKTIKA.
2. OBEKTIKA records that company-to-platform commission receipt.
3. The administrator separately records actual partner distributions within the partner's agreed 1–3% entitlement.
4. The remainder of the received pool is retained by OBEKTIKA.
5. The approved estimate is the same amount as the main contract and is the sole commission base. Additional work outside it is excluded.
6. Customer payments are paid directly to the construction company. OBEKTIKA does not process, receive, verify, reconcile, or gate its commission on customer payments.

The partner cabinet now reads the new partner distribution ledger. The company cabinet reports only contact, approved estimate/main contract amount, documents and work progress. Object closeout requires work completion only. Commission setup no longer requests an 8% customer advance or contract/acceptance milestone dates.

Legacy customer payment and legacy commission payout write endpoints return HTTP 410. Legacy read-only history remains retained. Existing deals with rows in the old `commission_payments` ledger are flagged and blocked from new ledger entries until their history is reconciled. The new settlement migration is additive and must be applied through the approved release before production operations are enabled.


## Migration 20261230 — remove customer advance gate

Run `20261230_remove_customer_advance_commission_gate.sql` after `20261229_company_commission_settlement_ledgers.sql`.

It removes the old 8% customer-advance minimum constraint, sets the compatibility field default to zero, retains a nonnegative check, and updates the commission-terms immutability trigger to protect the new company-to-platform receipts and partner distributions. Historical values and payment rows are not rewritten or deleted. New commission terms no longer depend on customer advances or contract/acceptance milestone dates.


## Migration 20261231 — enforce the approved pool range

Run `20261231_commission_pool_5_8.sql` after the commission formula and settlement migrations. It replaces the legacy 5–10% check with the approved 5–8% constraint. The migration validates every existing term against that range and aborts if any row is outside it; it does not rewrite financial records. Production data has not yet been reconciled against this constraint.
