# PLASTER PARTNERS — company registry profile activation

The company profile implementation is additive. Existing company accounts, assigned leads, reports, commissions and payments are not deleted or recreated.

## One-time database migration

In the EthioDeploy PostgreSQL SQL Editor, run the complete file:

`backend/migrations/20261208_company_registry_profile.sql`

It adds nullable legal-entity fields and representative-verification fields to the existing `companies` table, plus a unique partial index on INN. Existing rows remain valid and receive `representative_verification_status = 'unverified'`.

Do not run `backend/schema.sql` against the live database; it is the full reference schema for tests/new installations, not a production migration.

## Registry lookup provider

The API server uses Checko API v2 (`https://api.checko.ru/v2/company`) to retrieve data sourced from ЕГРЮЛ. Set the secret environment variable on the backend service:

`CHECKO_API_KEY`

Keep this key on the server only. Never put it in `admin.html`, `company.html`, `api-config.js`, or any public Pages file. Checko documents 100 requests per day free on its API page; actual limits and balances depend on your account and current tariff.

The lookup endpoint is admin-authenticated:
`GET /admin/company-lookup?inn=7707083893`

Company creation re-checks the INN server-side and stores the returned registry facts. If the provider key is absent, lookup returns `EGRUL_PROVIDER_NOT_CONFIGURED` and does not create a company profile.

## Representative verification

New profiles start with `pending`. An administrator must check the representative's authority using an appropriate document or other verified channel, then mark the representative verified or rejected and enter the basis in the required note. A company login or a matching INN alone is not proof of authority.

The verification decision is recorded in `audit_log`. Existing companies are not automatically marked verified.

## Deployment

The repository is connected to the existing EthioDeploy deployment from `main`. After the migration and backend secret are set, verify:

- `/health` returns `{"status":"ready"}`
- Admin can look up an INN and see registry data.
- Company creation saves the profile and sets representative status to `pending`.
- Admin verification changes the status and appears in the company portal.
- Existing companies and assigned leads remain visible.
