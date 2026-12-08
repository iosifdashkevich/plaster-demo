# PLASTER PARTNERS — Commission module rollout

The commission feature is additive and uses the existing API and PostgreSQL database.

## Apply the database migration

1. Open the PostgreSQL database connected to the existing `plaster-demo-web-staging` API service in EthioDeploy.
2. Open its SQL/query console.
3. Copy and run the complete file `backend/migrations/2026-12-08-commission-split.sql` from this repository (if not already applied).
4. Run `backend/migrations/2026-12-08-approved-estimate-contract-base.sql` to synchronize existing contract amounts with their approved commission estimates. Review the commented preview query first.
5. Confirm the statements complete successfully. Do not drop or recreate existing tables.
6. Redeploy/restart the API service if the platform does not automatically deploy the latest GitHub commit.

## Commission rules implemented

- The administrator-approved estimate is the contract amount and the sole commission base. Saving commission terms synchronizes `leads.contract_amount` to `deal_commission_terms.estimate_amount`.
- Extra work requested after signing and outside the approved estimate/contract is not commissionable and does not increase the commission base. Company deal reports cannot overwrite the approved contract amount.
- The total pool is 5–8% of the approved estimate for each deal. Admin and partner shares may total less than the pool; the remainder is unallocated and is not owed to either party.
- Admin and partner rates must sum exactly to the pool. Both amounts are calculated from the estimate and rounded to kopecks.
- Admin commission is one payment, eligible after the contract is marked signed and the construction company has received the any positive, administrator-verified customer advance (the advance amount does not affect commission eligibility).
- Partner commission is split into two halves. First half has the same signed-contract + any positive verified customer advance trigger; second half requires object acceptance and verified customer payments at least equal to the contract amount.
- The admin records a commission transfer only after it has actually been sent, using its bank reference/date. Customer payments to the construction company and commission transfers are separate records.
- Partner API returns only the partner's own rate, total, installments, paid and remaining amounts. Admin rate and admin amount are not included.
- Financial terms are locked after the first commission payment, while contract/acceptance milestone dates remain editable.

The migration does not create real payments or mark any existing lead as paid.
