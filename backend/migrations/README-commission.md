# OBEKTIKA — Commission module rollout

The commission feature is additive and uses the existing API and PostgreSQL database. The migrations below are release artifacts only; do not run them against production until the release is approved, a database backup is verified, and the hosting/data-localization checks are complete.

## Apply the database migrations

1. Open the PostgreSQL database connected to the existing API service.
2. Open its SQL/query console.
3. If the commission tables do not exist yet, run `backend/migrations/2026-12-08-commission-split.sql` first.
4. Run `backend/migrations/2026-12-08-approved-estimate-contract-base.sql` to synchronize existing contract amounts with their approved commission estimates. Review the commented preview query first.
5. Run `backend/migrations/20261209_commission_partner_1_3_admin_residual.sql` to migrate the historical commission formula and allocate the pool remainder to the platform.
6. Run `backend/migrations/20261210_platform_remainder_commission.sql` if it has not already been applied.
7. Run `backend/migrations/20261210_user_notifications.sql` if it has not already been applied.
8. Run `backend/migrations/20261210_customer_advance_minimum_8_percent.sql` to raise any existing advance threshold below 8% and add the database constraint.
9. Run `backend/migrations/20261212_commission_terms_lock_after_customer_payment.sql` to enforce database-level immutability after customer payments or recorded milestones. It does not rewrite existing financial data.
10. Run `backend/migrations/20261213_verified_payment_integrity_guard.sql` to enforce report ownership, report confirmation, reference presence, and report/contract payment caps for every new verified payment. Existing payment history is not rewritten.
11. Run `backend/migrations/20261215_lead_contract_amount_guard.sql` to prevent the canonical contract amount from diverging from the approved estimate.
12. Run `backend/migrations/20261216_company_report_review_guard.sql` to make submitted report facts immutable and prevent a reviewed report from being reclassified.
13. Run `backend/migrations/20261217_partner_installment_sequence_guard.sql` to enforce the partner first/second installment sequence and partner ownership at the database layer.
14. Run `backend/migrations/20261219_commission_payout_integrity_guard.sql` to enforce payout eligibility, exact installment amounts, signed/accepted milestone dates, verified customer-payment thresholds, and an initial payout-date rule. Step 15 supersedes that date rule so actual historical transfers can be entered later while future dates remain blocked. Existing payout history is not modified.
15. Run `backend/migrations/20261223_commission_payout_actual_date_guard.sql` to reject future-dated commission payouts while allowing an administrator to enter the actual historical bank-transfer date later. The immutable `recorded_at` field preserves the entry timestamp; existing payout history is not modified.
16. Run `backend/migrations/20261224_company_report_single_contract_base_guard.sql` to require company reports to use one amount for the approved estimate and main contract, and to reject direct-SQL attempts to change that amount. Existing report history is not rewritten.
17. Run `backend/migrations/20261226_commission_terms_lock_after_company_report.sql` to freeze the approved estimate and commission split once the company submits any financial report. Reports containing only a contact note do not lock terms; existing reports are not rewritten.
18. Run `backend/migrations/20261227_verified_payment_adjustments.sql` to add the append-only correction journal for verified customer receipts. It does not change existing receipts or activate adjusted-balance calculations in the API; do not use the new table operationally until the repository/API and all financial projections are upgraded in a later release.
19. Run `backend/migrations/20261228_verified_payment_net_read_model.sql` to add read-only per-receipt and per-lead net-balance views. This does not switch API calculations or activate adjustments.
20. Run `backend/migrations/20261229_company_commission_settlement_ledgers.sql` to add immutable records of the full commission pool received from the construction company and separate partner distributions by OBEKTIKA. This is additive; existing customer receipts and legacy commission payout history are preserved.
21. Confirm each statement completes successfully. Do not drop or recreate existing tables.
22. Redeploy/restart the API service only as part of the approved release.

## Commission and customer-payment rules

- The administrator-approved estimate is the amount of the main contract and the sole commission base. Saving commission terms synchronizes `leads.contract_amount` to `deal_commission_terms.estimate_amount`.
- The approved estimate and main contract are one financial indicator: one amount, one value, one commission base. Company reports use one field for this amount; legacy API/storage fields are mirrored to the same value and PostgreSQL rejects missing/mismatched pairs or any value different from the approved lead amount. Reports cannot redefine the approved base.
- Extra work requested outside the approved estimate/main contract is not commissionable and does not increase the commission base.
- The total confidential commission pool is 5–8% of the approved estimate. The partner receives 1–3%; the platform receives the remainder of the pool. The total pool and platform share are visible only to the administrator.
- The minimum customer advance is always 8% of the approved estimate, rounded to kopecks. The API derives this value; the administrator cannot lower or override it. The database constraint independently enforces the same minimum.
- The construction company submits the contract/payment report from its own cabinet, including the actual amount received and payment date. A report is a company declaration, not proof that the funds have been verified.
- The administrator reviews the report and separately records the verified customer payment with its reference/date. Only administrator-verified payments count toward the 8% threshold and full-contract-payment condition.
- The first half of the partner commission becomes payable only after the contract is signed and cumulative verified customer payments reach at least 8% of the approved estimate.
- The second half becomes payable only after object acceptance and cumulative verified customer payments reach the full approved contract amount.
- The administrator records a commission transfer only after it has actually been sent, using its bank reference/date. Customer payments to the construction company and commission transfers are separate ledgers.
- Partner API returns only the partner's own rate, total, installments, paid and remaining amounts. It does not expose the confidential pool or platform share.
- Commission terms become immutable after a company submits financial facts, the first verified customer payment, or a recorded contract/acceptance milestone; payout records are append-only. Contact-only reports do not freeze the approved estimate. PostgreSQL independently blocks changes to locked financial terms and already-recorded milestone dates.
- The API and PostgreSQL both validate commission payouts. The database guard rechecks the lead/partner relationship, signed contract, 8% verified advance, accepted object and full verified contract payment for the second tranche, and the exact amount of each payout. It rejects future-dated payout entries and empty bank references; historical transfer dates may be entered later because the immutable `recorded_at` timestamp preserves when the administrator entered the record.

The migrations do not create real payments, confirm company reports, or mark any existing lead as paid.


## Company report and payment reconciliation

The administrator finance ledger groups each immutable company report by its review status (pending_review, confirmed, disputed). Reported amounts are claims, not receipts. Only verified payment rows attached to confirmed reports count as customer cash received. The outstanding unverified claim amount is calculated as pending claims + disputed claims + any confirmed claim balance not yet covered by verified receipts; it is not calculated by subtracting all verified receipts from every report indiscriminately. Verified receipts are separately checked against confirmed report totals and the approved contract cap. The unique company_id/reference_hash constraint prevents the same bank reference from being registered under a second report for the same company.


## Verified customer receipt correction journal

Migration `20261227_verified_payment_adjustments.sql` adds `verified_payment_adjustments` as a separate append-only ledger. It supports two distinct events against one original verified receipt:

- `refund`: money was actually returned; a unique bank reference, encrypted reason, and actual adjustment date are required.
- `reversal`: an administrator corrects an erroneous verification; no bank transfer reference is accepted, but an encrypted reason and actor are mandatory.

PostgreSQL validates source-payment scope, locks the owning lead and original payment in a consistent order, prevents cumulative adjustments from exceeding the original receipt, rejects future-dated events, and blocks UPDATE/DELETE. The original `verified_payments` row is never modified.

**This is a schema/read-model foundation, not yet an active financial workflow.** Migration `20261228_verified_payment_net_read_model.sql` adds `verified_payment_net_by_payment` and `verified_payment_net_by_lead` as read-only projections of gross, refund, reversal, adjusted and net amounts. Current API aggregates, eligibility checks, and cabinet projections still read the original verified receipts. Do not insert production adjustments manually and do not treat this table as operational until the subsequent repository/API release changes all consumers to net verified receipts together.


## OBEKTIKA company commission settlement — current agreed model

The company pays the **entire 5–8% commission pool to OBEKTIKA**. The platform records that incoming commission separately from all customer payments. The administrator then records actual partner distributions within the partner's agreed 1–3% entitlement; the remaining received amount is retained by the platform.

Customer payments are made directly by the customer to the construction company. They are not processed, received, reconciled, or used as payment gates by OBEKTIKA's new commission-settlement model.

Migration `20261229_company_commission_settlement_ledgers.sql` adds:
- `company_commission_receipts`: actual commission received from the construction company;
- `partner_commission_distributions`: actual partner transfers made by OBEKTIKA;
- `company_commission_balance_by_lead`: read-only due/received/outstanding and partner/platform distribution summary.

This migration is a protected additive storage layer. The current API still contains legacy customer-receipt eligibility and payout paths; those consumers must be switched in a subsequent tested release before this new model becomes the live source of financial status. Do not remove legacy tables or apply this migration to production outside the approved release.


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
