# PLASTER PARTNERS — Commission module rollout

The commission feature is additive and uses the existing API and PostgreSQL database.

## Apply the database migration

1. Open the PostgreSQL database connected to the existing `plaster-demo-web-staging` API service in EthioDeploy.
2. Open its SQL/query console.
3. Copy and run the complete file `backend/migrations/2026-12-08-commission-split.sql` from this repository.
4. Confirm the statements complete successfully. Do not drop or recreate existing tables.
5. Redeploy/restart the API service if the platform does not automatically deploy the latest GitHub commit.

## Commission rules implemented

- The total pool is 5–10% of the estimate agreed for each deal.
- Admin and partner rates must sum exactly to the pool. Both amounts are calculated from the estimate and rounded to kopecks.
- Admin commission is one payment, eligible after the contract is marked signed and the construction company has received the any positive, administrator-verified customer advance (the advance amount does not affect commission eligibility).
- Partner commission is split into two halves. First half has the same signed-contract + any positive verified customer advance trigger; second half requires object acceptance and verified customer payments at least equal to the contract amount.
- The admin records a commission transfer only after it has actually been sent, using its bank reference/date. Customer payments to the construction company and commission transfers are separate records.
- Partner API returns only the partner's own rate, total, installments, paid and remaining amounts. Admin rate and admin amount are not included.
- Financial terms are locked after the first commission payment, while contract/acceptance milestone dates remain editable.

The migration does not create real payments or mark any existing lead as paid.
