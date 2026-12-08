# PLASTER PARTNERS — Admin panel completion backlog

Status: updated against the current repository implementation. The static partner/admin pages now call the API contract; they remain disconnected because no API/database is deployed. Do not enter real personal data.

## Implemented in code and covered by tests

- [x] Server-side administrator authentication; no hardcoded browser password.
- [x] Application review queue: approve, request clarification, decline.
- [x] Invitation issue/reissue with 72-hour expiry; raw token returned only to authenticated admin.
- [x] Lead review queue with status filtering and pagination.
- [x] Server-side lead status transitions, transactional status history and audit events.
- [x] Partner scope derived from authenticated session; partner can list only own referrals.
- [x] Server-side duplicate check using keyed contact hash; concurrent duplicate submissions tested against PostgreSQL.
- [x] Concurrent approval safeguard: one active invitation per contact; integration race test verifies one approval wins.
- [x] PostgreSQL schema, runtime wiring, persistent auth/session store and DB-backed rate limiter.
- [x] First-admin bootstrap CLI with one-time transaction lock; not run against production.
- [x] Company tenant role, company account creation, admin assignment of approved leads and company-scoped lead reads/actions.
- [x] Separate company cabinet with accept/decline actions; company rejection requires a reason.
- [x] Company deal report form for client contact, estimate, contract amount and claimed payment/date.
- [x] Administrator queue for company reports; submitted amounts remain unverified and do not auto-mark a lead paid or accrue rewards.
- [x] PostgreSQL integration test for company report persistence, attribution, company isolation and payment-claim separation.
- [x] PostgreSQL integration test verifies assigned-company visibility, company isolation and forbidden cross-company action.
- [x] CI runs API/security tests against PostgreSQL 16 and syntax-checks partner/admin/company page JavaScript.

## P0 — Complete before real leads or production

- [ ] Select and approve hosting provider, database region, billing limits and operational access.
- [ ] Deploy PostgreSQL and HTTPS API; apply schema with least-privilege database role.
- [ ] Configure production secrets through host secret manager; verify TLS, CORS allowlist and health/readiness.
- [ ] Configure `window.PLASTER_API_BASE` for partner/admin pages and run live end-to-end smoke tests with synthetic records.
- [ ] Complete Russian personal-data localization and legal review: operator/controller details, consent wording/version, retention, withdrawal/deletion, backup and incident response.
- [ ] Add SmartCaptcha or equivalent anti-abuse protection to public partner application intake.
- [ ] Add admin lead detail view with consent record, source/referral token and audit history.
- [ ] Implement approved-lead export/handoff batch: batch ID, explicit approved-only selection, CSV/XLSX download, persist exported lead IDs/time/actor, prevent accidental duplicate export and require reason for re-export.
- [ ] Add immutable attribution review and audited admin override for attribution conflicts.
- [ ] Add partner pause/reactivation and profile/agreement version acceptance.
- [ ] Verify admin, partner and company role checks on every route with negative permission tests.
- [ ] Add company user password reset/rotation and pause/reactivation controls before issuing company accounts broadly.

## P1 — Operations and reconciliation

- [ ] Admin reconciliation actions: confirm/dispute company report, attach supporting evidence and record verified payment separately.
- [ ] Company employee subaccounts and company-level role permissions.
- [ ] Reward ledger: estimated, accrued, approved, paid; configurable approved rate and basis. Do not hardcode the 3–5% guideline until the owner approves final terms.
- [ ] Partner notifications for status changes, without internal notes or other partners' data.
- [ ] Admin search by partner, status, date, city, batch and duplicate flag.
- [ ] Audit log export and backup/restore drill.
- [ ] Data retention and deletion/withdrawal workflow.

## P2 — UX and quality

- [ ] Mobile detail drawer/modal for lead and partner records.
- [ ] Empty/loading/error states and safe network retry.
- [ ] Accessible labels, keyboard focus and confirmation before destructive actions.
- [ ] Test iPhone Safari viewport, add-to-home-screen behavior and export download.
- [ ] Automated tests for attribution, export, permissions and reward calculation.

## Release gate

Do not accept real leads, use real personal data, or remove any test-mode/release warning until P0 is complete, hosting and legal requirements are reviewed, and a live end-to-end workflow is verified. No paid resources or production bootstrap without the owner's explicit approval.
