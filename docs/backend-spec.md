# PLASTER PARTNERS — backend specification

## Current constraints

- Keep the existing website and all existing URLs unchanged.
- No paid services at this stage.
- Do not use the user's existing Supabase projects; they contain unrelated PO-BARTER data.
- Yandex Cloud is paused for now.
- Do not collect real personal data through a foreign-hosted free backend. Before production intake, confirm the Russian personal-data storage/location requirements and choose a suitable Russian data location/provider.
- Existing frontend is a static GitHub Pages site. Its current signup form is demonstration-only and does not persist data.

## Workflow

Partner → referral submitted → administrator review → approved lead → export package → PLASTER.

Partners can see only their own referrals. Administrators can see all referrals. A referral is not exported to PLASTER until an administrator approves it.

## Roles

- `partner`: manage own profile and own referrals; view own referral statuses and calculated rewards.
- `admin`: review all referrals, detect duplicates, change status, confirm calculation base/reward, and export approved referrals.

## Entities

### partners
- id: UUID
- created_at: timestamp
- name: string
- phone: string
- email: optional string
- partner_type: enum (acceptance_inspector, technical_supervision, realtor, designer, supplier, other)
- status: enum (pending, active, suspended)
- auth_user_id: authentication provider ID

### referrals
- id: UUID (public referral ID)
- partner_id: UUID
- created_at: timestamp
- client_name: string
- client_phone: string
- property_or_project: optional string
- consent_confirmed: boolean
- consent_recorded_at: timestamp
- status: enum (new, checking, duplicate, approved, rejected, transferred, completed)
- admin_note: optional string
- duplicate_of: optional UUID
- approved_at: optional timestamp
- transferred_at: optional timestamp

### rewards
- id: UUID
- referral_id: UUID
- calculation_base: optional decimal
- rate: optional decimal
- amount: optional decimal
- status: enum (pending, confirmed, payable, paid, cancelled)
- confirmed_by: optional admin ID
- confirmed_at: optional timestamp

Reward percentage and calculation base are not hard-coded as final terms; they must be confirmed by PLASTER and reflected in the partner agreement.

## Required access rules

- Every partner query must be scoped by authenticated partner_id on the server, not only hidden in the UI.
- Partners must never be able to read or edit another partner's referrals or rewards.
- Admin privileges must be validated server-side.
- Do not expose service-role keys, database passwords, or admin tokens in frontend JavaScript.
- Validate and normalize phone numbers on the server.
- Duplicate checking should compare normalized phone and other agreed identifiers; do not automatically reject without admin review.
- Record status changes and exports in an audit log.

## API contract

- POST /auth/partner-register
- GET /partner/me
- PATCH /partner/me
- POST /referrals
- GET /referrals/mine
- GET /referrals/{id}
- GET /admin/referrals
- PATCH /admin/referrals/{id}/status
- POST /admin/referrals/{id}/approve
- POST /admin/export

All endpoints require authentication except partner registration. Authorization and validation must run on the server.

## Implementation order

1. Confirm production data-location and legal requirements.
2. Select a backend with a suitable Russian data location and predictable no-cost/low-cost path.
3. Create database tables, authentication, and server-side access policies.
4. Implement partner registration and private partner cabinet.
5. Implement referral submission, duplicate review, and statuses.
6. Implement administrator panel, audit log, and approved-only CSV/XLSX export.
7. Test with synthetic data; only switch to real personal data after security and legal checks.

## Free alternative assessment

Cloudflare Workers + D1 and Supabase Free can support technical development, but their default data storage is outside Russia. Use them only with synthetic test data unless the legal/data-location assessment confirms an applicable lawful arrangement. Free tiers may pause or enforce quotas; they are not a production availability guarantee.
