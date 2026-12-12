# OBEKTIKA backend

## Current implementation

This repository contains the API core and static partner, administrator and construction-company cabinets for the OBEKTIKA partner platform.

- `functions/api/handler.js` — API routes, input validation, CORS allowlist, fail-closed storage check, partner/admin authorization and lead/application workflows.
- `functions/api/application-workflow.js`, `lead-workflow.js` — server-side status transition rules.
- `functions/api/postgres-repository.js` — PostgreSQL adapter for application intake/review, invitations, lead intake, duplicate detection, partner/company scoped reads, admin queue and controlled company assignment.
- `company.html` — separate company cabinet; company users see only assigned leads, can accept/decline and submit an append-only report with the approved estimate/main-contract amount, contact and work-progress comment. Customer payment amounts and dates are not collected.
- Admin panel includes the company-report review queue and the separate commission-settlement ledger. Company-to-OBEKTIKA commission receipts and OBEKTIKA-to-partner distributions are recorded independently of customer payments.
- `functions/api/postgres-auth-store.js` — persistent PostgreSQL user/session store.
- `functions/api/auth.js` — login, opaque bearer sessions, role guards and logout/revocation.
- `functions/api/security.js` — AES-256-GCM field encryption, keyed HMAC contact lookup, scrypt password hashes and opaque session token utilities.
- `functions/api/runtime.js` — Node.js serverless runtime wiring, PostgreSQL connection and database-backed rate limiter.
- `functions/api/bootstrap-admin.js` — one-time CLI bootstrap for the first admin; requires the administrator email and phone, plus configured NotiSend delivery, and sends the initial email-verification link. Credentials and provider secrets are supplied through environment variables and are never committed.
- `schema.sql` — legacy PostgreSQL reference only; it is not deployed and the current file contains duplicated/incomplete SQL fragments, so **do not use it to bootstrap a database**. Use only a reviewed, ordered migration sequence against a backed-up synthetic/test database; a clean canonical bootstrap schema must be regenerated and validated separately.
- `migrations/20261208_company_registry_profile.sql` — adds the encrypted legal-profile and representative-verification fields used by the construction-company cabinet and administrator verification workflow. Apply after the baseline `companies` table exists and before deploying code that reads these fields; it is additive and preserves existing company rows.
- `migrations/20261209_company_phone_client_email.sql` — adds encrypted company-phone and client-email columns used by lead/company contact workflows. Apply after the baseline `companies` and `leads` tables exist and before deploying code that reads these fields; it stores no plaintext contact data and does not rewrite existing rows.
- `migrations/20261208_partner_archive_status.sql` — required for an existing database before using partner archive/restore; adds the distinct `archived` status without changing existing partner rows.
- `migrations/20261210_user_notifications.sql` — required for an existing database before deploying in-app notifications; creates per-user notification storage and unread indexes. Apply it once to the production PostgreSQL database before releasing the API version that uses these routes.
- `migrations/20261210_platform_remainder_commission.sql` — adds a generated `platform_percent = total_pool_percent - partner_percent` column. The legacy `admin_percent` field is retained as nullable history and is no longer used for calculations. Apply only after database backup and review, before deploying the matching API version; do not run it automatically.
- `migrations/20261210_customer_advance_minimum_8_percent.sql` — historical migration from the retired customer-payment-gated commission model. If the database migration history requires it, apply only in chronological order and then apply `20261230_remove_customer_advance_commission_gate.sql`; the 8% threshold is not part of the current operating model and must not remain active.
- `migrations/20261212_commission_terms_lock_after_customer_payment.sql` — historical guard from the retired customer-payment model. Later migration `20261230_remove_customer_advance_commission_gate.sql` replaces the financial-event lock conditions with company commission receipts, partner distributions, company deal reports and recorded contract/acceptance milestones; it does not rewrite historical records.
- `migrations/20261213_verified_payment_integrity_guard.sql` — enforces confirmed report ownership and cumulative payment caps at the database layer.
- `migrations/20261212_client_electronic_consent_registry.sql` — creates immutable client-consent text versions, hashed one-time consent requests, encrypted exact-text evidence, append-only grant/revocation events and separate hashed revocation credentials. Draft text versions are seeded inactive; no consent request can be issued until a separately reviewed text is explicitly approved and activated.
- `migrations/20261212_consent_templates_legal_approval_gate.sql` — idempotently deactivates the original client-processing and company-transfer templates. Apply after the registry migration to close the gate on databases where the earlier draft migration may already have been applied. Do not reactivate without documented legal approval.
- `migrations/20261212_partner_application_consent_registry.sql` — creates the separately versioned partner consent text and immutable application evidence registry; the seed remains inactive until legal approval.\n- `migrations/20261212_partner_application_consent_receipt_nonce.sql` — adds a nullable receipt nonce and a partial unique index so server-issued partner-consent receipts can be consumed only once; apply after the partner consent registry migration and before deploying the matching API. Existing evidence rows remain unchanged.
- `migrations/20261212_company_privacy_policy_url.sql` — adds a nullable HTTPS policy URL to each company profile. The admin endpoint stores and audit-logs the verified URL; transfer-consent requests snapshot it and reject confirmation if it changes.\n- `migrations/20261212_consent_templates_draft_v2.sql` — adds new, release-aligned draft text versions for client processing and exact-company transfer. It preserves the old versions and inserts both new versions with `active=false`; apply after the registry and legal-approval-gate migrations only in a synthetic/test database until legal approval. The runtime template hash is calculated from the exact stored text.
- `migrations/20261212_consent_revocation_timestamp_guard.sql` — follows the consent registry migration and enforces `revoked_at >= granted_at` for revoked records. It validates existing rows and is repeatable; it does not create or establish identity verification.
- `migrations/20261212_single_active_company_transfer_consent.sql` — prevents multiple active transfer consents for the same lead and recipient company. It aborts without changing data if duplicate active grants already exist; apply after the consent registry and revocation guard migrations. The API also serializes concurrent confirmations and rejects duplicate active grants.

**Consent-page flow (12 Dec 2026):** `consent.html` supports both client-processing and exact-company transfer consent. For `company_transfer`, the page shows the recipient snapshot, hides the email field and requests OTP only through the server; the server sends it to the email encrypted on the original lead and never accepts a replacement address from the browser. The client enters name and phone for comparison with the existing lead. Both purposes require OTP. This code verifies control of the stored email, not legal identity by itself. The intake feature flag remains off and draft templates remain inactive.

**Consent safeguards — implemented in the release branch, not production-enabled:** separate purpose-bound email OTP is implemented for both `client_processing` and `company_transfer`. Processing consent sends the code to the email entered by the client; transfer consent ignores any browser-supplied address and sends the code only to the email encrypted on the existing lead, with the challenge bound to the exact request, lead and company. Codes are stored only as keyed hashes and consumed atomically with the consent record. `email_otp` confirms control of the email address; it is not represented as conclusive proof of legal identity. Company assignment and company access require an active recipient-bound transfer consent with `verification_method='email_otp'`. Never accept a caller-supplied `email_otp` flag as proof. Partner application consent uses a separate server-issued, signed, short-lived receipt bound to the applicant name/email, exact active template and rendered-text hash. The receipt is single-use: PostgreSQL stores its nonce with immutable consent evidence in the same transaction as the application. This records the separate affirmative API action; it does not prove legal identity or replace legal approval. The template remains draft/inactive. Keep `PERSONAL_DATA_INTAKE_ENABLED=false` until CI/PostgreSQL tests pass, legal approval is obtained, operator/processor details and Russian data localization are verified, and the RKN obligations are addressed.
- `migrations/20261212_document_orphan_cleanup_queue.sql` — creates the retry queue for published objects whose storage cleanup acknowledgement failed. Apply after the document registry and before deploying code that reads the queue; do not enable cleanup jobs until Selectel bucket versioning/retention is verified.
- `migrations/20261214_account_email_identity.sql` — makes email the only login identifier for every role, preserves encrypted phone contacts separately, and adds hashed verification/reset tokens plus an encrypted email outbox. It adds the `partner_applications.email_hash/email_cipher` columns before referencing them. A preflight aborts the entire transaction if any existing partner cannot be mapped to one unambiguous email from a consumed invitation; do not bypass this guard or substitute a phone number. Resolve the partner email through an administrator-assisted, privacy-safe process before retrying. Review and back up the database before applying; do not run automatically.
- `migrations/20261214_api_rate_limits.sql` — creates the shared PostgreSQL fixed-window rate-limit buckets used by every API instance. Bucket keys contain keyed IP/route hashes, not raw IP addresses. Apply before deploying the runtime rate limiter; without this table, requests can fail when the limiter queries PostgreSQL. The migration is additive and does not change existing account or business data.
- `migrations/20261215_lead_contract_amount_guard.sql` — prevents direct database updates from detaching `leads.contract_amount` from the approved `deal_commission_terms.estimate_amount`. Apply after the commission terms table exists and before deploying code that relies on the canonical contract amount. Guard-only; it does not rewrite financial records.
- `migrations/20261216_company_report_review_guard.sql` — preserves one-way administrator review decisions for company reports (`pending_review` to `confirmed` or `disputed`) and freezes reviewer metadata. Current company reports are not customer-payment claims.
- `migrations/20261217_partner_installment_sequence_guard.sql` — historical guard for the retired two-installment partner payout model. It remains in migration history for reproducibility; the current model uses actual partner distributions in `partner_commission_distributions`, with no first/second tranche gate.
- `migrations/20261226_commission_terms_lock_after_company_report.sql` — freezes approved commission terms after a company submits financial facts, even before a verified customer payment or contract milestone; contact-only reports do not trigger the lock.
- `migrations/20261229_company_commission_settlement_ledgers.sql` — adds immutable company-to-platform commission receipts, partner distributions and an admin-only reconciliation view. Apply after the preceding commission/schema migrations and backup review.
- `migrations/20261230_remove_customer_advance_commission_gate.sql` — removes the obsolete 8% customer-advance constraint and replaces the old terms-lock trigger with current-model financial events. Apply immediately after `20261229_company_commission_settlement_ledgers.sql`; do not enable new settlement writes until both migrations are installed.
- `migrations/20261231_commission_pool_5_8.sql` — tightens the existing commission-pool database constraint from 5–10% to the approved 5–8% range. The migration validates existing rows against the approved range and aborts if any term is outside 5–8%; it does not rewrite records. Production data has not yet been reconciled against this constraint. Apply after the commission formula and settlement migrations, after backup verification; this changes a constraint only and does not rewrite records.
- `migrations/20261211_document_registry_foundation.sql` — creates the private document registry, immutable version metadata, tenant-scope guards and append-only audit events. Apply before any document API or later document migration; requires the existing leads, partners and companies schema.
- `migrations/20261218_document_publication_state.sql` — adds the immutable published-object key and database guards for the two-phase quarantine-to-private-publication transition. Apply after the registry foundation and before upload-expiry/automatic-release migrations.
- `migrations/20261218_document_upload_expiry.sql` — stores the exact expiration time of each newly issued private upload URL and indexes pending intents for cleanup. Existing rows remain nullable and are not expired retroactively. Apply before deploying the matching document-upload API.
- `migrations/20261220_document_manual_review_without_scanner.sql` — adds the explicit `not_scanned` state without treating it as clean. It is followed by `20261221_document_automatic_release_and_access_block.sql`, which adds automatic release audit actions and administrator access-block state. Apply both after the document registry, publication-state and upload-expiry migrations, only after backup/restore and data-localization approval.
- `migrations/20261222_document_quarantine_cleanup_retry.sql` — tracks successful deletion of the quarantine source after automatic publication and adds its audit event. Apply after the automatic-release migration; do not enable the cleanup worker until the selected Selectel bucket's versioning and retention semantics are verified.
- `migrations/20261225_partner_source_document_assignment.sql` — links explicitly shared partner source files to the company assigned to their lead, including safe backfill of earlier uploads; records the linkage in the append-only document audit trail. Apply after `20261222_document_quarantine_cleanup_retry.sql` as the final document-schema migration.
- `schema.yql` — earlier YDB schema for the paused Yandex Cloud approach.

The API encrypts direct identifiers before persistence and uses keyed HMAC values for duplicate lookup. Session tokens are opaque and only their hashes are stored. Partner access is scoped to the authenticated partner ID. Admin review and lead status changes use transactional repository operations and audit/status events. The `/health` endpoint now checks database connectivity and the presence of required core tables instead of reporting ready merely because environment variables exist.

## Test

From `backend/functions/api`:

```sh
npm install
npm test
```

The GitHub Actions backend workflow runs the API/security suite against PostgreSQL 16, including real-database integration tests for onboarding, duplicate referral detection, role isolation, immutable company commission receipts, partner distributions, legacy-history protection, commission reconciliation and document lifecycle controls. It syntax-checks the inline JavaScript in all three cabinets and the shared `account.html` verification/recovery page. The concurrent duplicate-submission test verifies that PostgreSQL advisory locking allows only one non-duplicate referral for the same keyed contact.

## Frontend API endpoint

The three static cabinets load the shared root-level `api-config.js` before their application scripts. After deploying the backend, set `window.PLASTER_API_BASE` there to the backend HTTPS origin (without a trailing slash). Leave it empty while no verified backend exists; the cabinets then remain disconnected and fail closed. Never place secrets or database credentials in this public file.

## Runtime configuration

The platform uses `Europe/Moscow` as its shared business calendar for all no-backdating checks. This is a single operational timezone for the nationwide service; it does not depend on the administrator's or company's device location.

Required environment variables:

- `DATABASE_URL`
- `PERSONAL_DATA_INTAKE_ENABLED` — set to `true` only after the operator has confirmed Russian data localization, backups, required Roskomnadzor notification/legal basis, and separate-consent evidence handling. If unset or any other value, new partner applications and client referrals fail closed with `PERSONAL_DATA_INTAKE_DISABLED`.
- `PII_ENCRYPTION_KEY` — 32 bytes encoded as base64
- `PII_LOOKUP_HMAC_KEY` — 32 bytes encoded as base64

Required for account activation and transactional authentication email:
- `NOTISEND_API_TOKEN` — NotiSend API token; backend secret only.
- `NOTISEND_FROM_EMAIL` — verified sender address on the OBEKTIKA domain.
- `NOTISEND_PAYMENT_MODE` — explicit provider billing mode: `subscriber_priority`, `credit_priority`, `subscriber` or `credit`. Never rely on the provider default.
- `APP_PUBLIC_URL` — public HTTPS origin used to construct account links; runtime fallback is `https://obektika.ru`. Both `account.html` and `privacy.html` currently return HTTP 404 on the published site although they exist in the release branch. Do not enable real verification/reset email delivery or personal-data intake until the release is published and both `https://obektika.ru/account.html` and `https://obektika.ru/privacy.html` return HTTP 200. The GitHub Pages path is not a valid fallback until it also serves both pages.

Optional email setting:
- `NOTISEND_FROM_NAME` — sender display name; defaults to `OBEKTIKA`.

**Live-domain deployment gate (verified 12 Dec 2026):** `https://obektika.ru/partner.html` is reachable but still displays “Подключение сервера не завершено” and says the API is not published. The configured EthioDeploy endpoint `https://plaster-demo.ethiodeploy.app/health` currently returns `{"status":"ready"}`; this proves only that the health route responds, not that the live portal is correctly wired or that NotiSend delivers mail. The public `https://obektika.ru/api-config.js` fetch returned empty content. The following release pages return HTTP 404 on the live domain: `/account.html`, `/privacy.html`, `/consent.html`, `/consent-record.html`, `/partner-application-consent.html`, `/client-consent-company.html` and `/client-consent-obektika.html`. Therefore the current public site is not the release branch. Do not send live verification/consent links or enable real intake until the correct release assets and API are deployed to the approved EthioDeploy hosting and every linked page is rechecked over HTTPS.

Configure SPF/DKIM and verify the sender domain in NotiSend before enabling real delivery. Do not send API tokens through chat or put them in the frontend. If the mailer is not configured, account creation/activation requiring verification fails closed; public recovery routes return a configuration error. Verification and reset messages are currently sent synchronously by the API request after the encrypted outbox/token transaction commits. The outbox records delivery state, but no background worker or automatic retry processor is installed; do not describe pending/failed rows as automatically retried. CI uses a mock mailer and never sends real email.

Optional PostgreSQL TLS configuration:

- `PGSSL_CA` — trusted CA certificate. When supplied, the runtime verifies the PostgreSQL server certificate.
- EthioDeploy's injected internal `DATABASE_URL` uses the private network and does not require an SSL override. For an external database URL, use the provider's TLS-required connection string (for EthioDeploy, it includes `sslmode=require`).

The runtime uses a PostgreSQL pool with bounded connections and a shared database rate limiter. Missing configuration fails closed. The schema includes `api_rate_limits`; apply schema only after the hosting region, database role, backups and billing are approved.

## Create the first administrator

Run only after the core schema and `20261214_account_email_identity.sql` migration are applied and runtime secrets are configured. This command is intentionally one-time: it takes a transaction-level advisory lock and refuses to create an admin if one already exists.

```sh
cd backend/functions/api
export DATABASE_URL='...'
# Optional: set only when using a custom trusted CA for PostgreSQL TLS
# export PGSSL_CA='...'
export PII_ENCRYPTION_KEY='...'
export PII_LOOKUP_HMAC_KEY='...'
export BOOTSTRAP_ADMIN_EMAIL='admin@example.com'
export BOOTSTRAP_ADMIN_PHONE='+79991234567'
export BOOTSTRAP_ADMIN_PASSWORD='use-a-unique-password-at-least-12-characters'
export NOTISEND_API_TOKEN='...'
export NOTISEND_FROM_EMAIL='security@your-verified-obektika-domain'
export NOTISEND_PAYMENT_MODE='subscriber' # free tier: recipients count toward the 200-contact limit; confirm account tariff
# Set only after https://obektika.ru/account.html is publicly available (HTTP 200)
export APP_PUBLIC_URL='https://obektika.ru'
npm run bootstrap-admin
unset BOOTSTRAP_ADMIN_PASSWORD BOOTSTRAP_ADMIN_EMAIL BOOTSTRAP_ADMIN_PHONE NOTISEND_API_TOKEN
```

Do not put credentials in Git, chat, logs or shell scripts committed to the repository. Prefer your host's secret manager or a secure temporary environment. The bootstrap creates an email login hash/cipher, an unverified recovery-email hash/cipher, an encrypted mandatory administrator contact phone, a scrypt password hash and an audit record. It then sends the initial verification link through NotiSend. If delivery fails after the account transaction commits, retry through `https://your-public-origin/account.html?action=resend`; the administrator cannot sign in until the email is verified. The sender domain must already be verified and SPF/DKIM configured in NotiSend.

## Workflow

1. Applicant submits partner application with privacy consent.
2. Admin reviews the application.
3. Approval creates a partner invitation, valid for 72 hours; only its keyed hash is stored. Approvals for the same contact are serialized in PostgreSQL, and a second active invitation for that contact is refused until the first is used or expires. The integration suite races two approvals for one synthetic contact and asserts that exactly one live invitation is created.
4. Admin delivers the invitation URL privately.
5. Partner activates the account and sets a password.
6. Partner signs in, sees their referral code and submits referrals with client consent.
7. Duplicate candidates enter review; admin controls referral status and reward progression.
8. Admin creates a company account and assigns an approved lead to that company.
9. Company sees only assigned leads and can accept into work or decline with a reason. It can submit contact and work-progress facts and the single approved estimate/main-contract amount, plus the applicable deal documents. It does not submit customer payment amounts or dates; customer payments are outside OBEKTIKA's commission settlement workflow. Attribution remains with the referring partner and cannot be changed by company users.

Partner invitation and email verification/reset tokens are placed in URL fragments, not query strings, and are removed from the address bar after successful use. Transactional email is implemented through the backend-only NotiSend adapter. New partner, company and administrator email identities must be verified before email login is allowed. Email is the only login identifier for every role. Phone is mandatory encrypted contact data and is never accepted for authentication. The account-identity migration backfills a partner email from its consumed application/invitation only when the match is unambiguous; ambiguous legacy accounts require administrator-assisted correction. Existing already-issued sessions may be used temporarily to complete email verification, but no new phone-based sessions are created. The account-identity migration is additive but must be applied before deploying code that reads `login_hash`/`login_cipher`; do not deploy the changed API against an unmigrated database.

## Release blockers — real personal data remains disabled

Historical infrastructure checks (performed 2026-12-08; these are not proof of current deployment state):
- At that time, `https://plaster-demo.ethiodeploy.app` returned `{"status":"ready"}` from read-only `GET /health`. Re-check the live service before relying on it.
- PostgreSQL is connected to the backend; the deployed health endpoint checks database connectivity and required core tables.
- `api-config.js` currently points the public partner, admin and company cabinets to the deployed HTTPS API origin. The latest GitHub Pages deployment succeeded.
- Read-only smoke checks confirmed role-protected partner/company routes reject requests without a session (HTTP 401). The admin overview route is `/admin/overview`; do not use `/admin/summary`.
- The synthetic commission lifecycle is covered by CI against an ephemeral PostgreSQL 16 database. This is not a production smoke test and does not authorize live payout actions.

Remaining blockers:
- Confirm Russian personal-data localization, controller/operator details, consent wording, retention/deletion policy, backups, access controls and incident response before processing real data.
- Confirm hosting region, provider, pricing and spending limits before any paid infrastructure changes.
- Complete deployed role-isolation and financial reconciliation tests for the current company-to-OBEKTIKA receipt ledger, partner-distribution ledger, partner entitlement ceiling and total 5–8% pool ceiling. Customer-payment and legacy two-tranche payout triggers are historical only and must not be used as release acceptance criteria.
- Confirm restore procedure against a separate test copy, not the working database.

Do not use the unrelated PO-BARTER Supabase project. Do not enter real partner or client personal data in test fixtures.

## iPhone-friendly workflow

Code changes can be made through the connected GitHub integration. Cloud account authorization, billing approval and production secret setup require the owner's authenticated session. Never send passwords, private keys or service-account JSON in chat.

## Existing URLs — keep unchanged

- Main site: https://iosifdashkevich.github.io/plaster-demo/
- Partner cabinet: https://iosifdashkevich.github.io/plaster-demo/partner.html
- Admin panel: https://iosifdashkevich.github.io/plaster-demo/admin.html
- Shared email verification and password recovery: https://iosifdashkevich.github.io/plaster-demo/account.html
- Company cabinet: https://iosifdashkevich.github.io/plaster-demo/company.html

The partner, admin and company pages are configured to use the API origin recorded in `api-config.js`. This repository documentation does not independently verify the live deployment; re-check the deployed health endpoint and role-protected routes before each release.

## References

- `api-contract.md` — endpoint/security contract.
- `schema.sql` — PostgreSQL reference schema.
- `schema.yql` — paused YDB schema.
- `../docs/partner-onboarding-and-lead-flow.md` — partner onboarding and referral flow.


## HTTP service / container deployment

The API now has a standard Node.js HTTP entrypoint at `functions/api/server.js`. It adapts requests to the existing API Gateway-style handler and preserves the existing CORS, validation, authentication and fail-closed behavior.

- Start locally: `cd backend/functions/api && npm install && npm start`
- Health endpoint: `GET /health` (returns ready only after the required PostgreSQL tables are reachable)
- Container build context: repository root
- Dockerfile: `backend/Dockerfile`
- EthioDeploy deployment: use the repository root as the build context and `backend/Dockerfile` as the Dockerfile; ensure the service routes traffic to the injected `PORT` (fallback `3000`).
- Container listens on the injected `PORT` (defaults to `3000`); the Docker image exposes `3000`.

Required runtime secrets: `DATABASE_URL`, `PII_ENCRYPTION_KEY`, and `PII_LOOKUP_HMAC_KEY`. `PGSSL_CA` is optional and enables explicit server-certificate verification when a trusted CA is available. Never commit these values or place them in client-side HTML.

**Deployment is not production-ready until database schema and secrets are configured.** A host that stores personal data outside the Russian Federation must not be used for real Russian citizens' personal data without a verified legal basis and compliance review. Use synthetic records only for infrastructure smoke tests until the data-localization, operator, consent, retention, backup and incident-response requirements are confirmed. This pull request does not provision, migrate or modify any cloud service or production database. Infrastructure state must be verified separately; do not infer backup, restore readiness or data residency from a successful code test.
## Transactional email provider (NotiSend)

- `functions/api/notisend.js` contains a backend-only adapter for NotiSend `POST https://api.notisend.ru/v1/email/messages`.
- The adapter requires an explicit `payment` mode (`subscriber_priority`, `credit_priority`, `subscriber`, or `credit`) instead of silently inheriting the provider default. Confirm the selected mode and account billing terms in NotiSend before enabling sending.
- Runtime configuration uses server-side secrets only: `NOTISEND_API_TOKEN`, `NOTISEND_FROM_EMAIL`, optional `NOTISEND_FROM_NAME`, `NOTISEND_PAYMENT_MODE`, and `APP_PUBLIC_URL`. The sender domain must be verified with the provider and its SPF/DKIM records published.
- The adapter is wired into the runtime email-auth service, which issues hashed one-time verification/reset tokens and writes encrypted delivery records to the transactional outbox. The project owner has confirmed that the NotiSend environment variables were previously added to the hosting environment; this repository cannot independently inspect secret values or prove that the deployed runtime loaded them. CI uses mocked delivery only: no API token is committed and no real email is sent by the test suite. Live delivery and sender-domain verification still require a controlled end-to-end check.
- Network failures are not retried automatically because a timeout may happen after provider acceptance; blindly retrying security emails could deliver duplicate links.
- Do not enable real sending until the sender domain and billing mode have been verified in the authenticated NotiSend account.


## Selectel S3 Object Storage (primary provider)

The primary document-storage integration is Selectel S3. It reuses the provider-neutral `functions/api/storage-adapter.js`; upload authorization, quarantine keys, 15 MB validation, SHA-256 verification, automatic publication and private download authorization remain unchanged. The previous Yandex adapter is retained as a legacy alternative and is not selected when `DOCUMENT_STORAGE_PROVIDER=selectel_s3`.

Backend-only environment configuration:

- `DOCUMENT_STORAGE_PROVIDER=selectel_s3`
- `DOCUMENT_STORAGE_BUCKET` — dedicated private bucket name.
- `DOCUMENT_STORAGE_ACCESS_KEY_ID` — Selectel S3 Access Key.
- `DOCUMENT_STORAGE_SECRET_ACCESS_KEY` — Selectel S3 Secret Key; secret manager only.
- `DOCUMENT_STORAGE_ENDPOINT=https://s3.ru-6.storage.selcloud.ru` — optional; the integration is pinned to the verified ru-6 endpoint.
- `DOCUMENT_STORAGE_REGION=ru-6` — optional; signing region for the ru-6 pool.
- `DOCUMENT_STORAGE_VERSIONING_MODE=disabled` — set only after confirming the bucket's versioning is disabled; required before the quarantine cleanup worker can physically delete objects.

The adapter uses virtual-hosted addressing and AWS Signature Version 4 presigned URLs. Selectel documents support for private-by-default requests, S3 CORS, bucket policies, object copy, and conditional writes including `If-None-Match`. Selectel's S3 API does not support bucket ACL or bucket-side encryption configuration; do not send ACL or server-side-encryption headers. Do not enable versioning or Object Lock for the initial pilot.

#### Mandatory quarantine write protection

The upload adapter signs every quarantine PUT with `If-None-Match: *`. Add the following **additional Deny statement** to the bucket policy, preserving any existing least-privilege statements. This prevents a caller from writing to `quarantine/*` without the conditional header:

```json
{
  "Sid": "DenyQuarantinePutWithoutIfNoneMatch",
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:PutObject",
  "Resource": "arn:aws:s3:::YOUR_BUCKET_NAME/quarantine/*",
  "Condition": {
    "Null": {
      "s3:if-none-match": "true"
    }
  }
}
```

Replace `YOUR_BUCKET_NAME` with the actual bucket name. Do not apply this rule to `documents/*`: the backend publishes approved objects using server-side CopyObject. After setup, verify with synthetic data that the first signed PUT succeeds, a second PUT to the same key returns `412 Precondition Failed`, and the backend can copy the approved test object into `documents/`.

For browser-direct uploads, apply `backend/selectel-s3-cors.json` to the bucket after checking the exact deployed frontend origins. It allows only PUT from the listed OBEKTIKA origins and permits only `Content-Type` and `If-None-Match` request headers. No wildcard origin is used.

Create the bucket as **private**, in a Russian region/pool selected for the deployment. Choose standard storage for frequently accessed deal documents; storage class cannot be changed after bucket creation. Create a dedicated S3 service user/key with only the required bucket access. Never put credentials in frontend configuration, repository files, or chat.

The Selectel S3 product documentation states that S3 is designed to meet 152-FZ by default; this does not replace OBEKTIKA's own assessment of data location, access, backup/restore, retention and deletion obligations. Verify the selected pool and backup/restore procedure before real personal data is stored.

The adapter deliberately does not enable scanning. When no scanner is configured, the existing workflow records `not_scanned`, verifies actual file bytes/signature/size/SHA-256 and automatically publishes eligible files to the private `documents/` prefix after those server-side integrity checks; there is no per-file administrator approval step in this temporary mode. Do not describe `not_scanned` as malware-clean. Use synthetic documents during initial integration.

## Yandex Object Storage (S3-compatible; legacy)

The provider-specific adapter is in `functions/api/yandex-s3-storage.js`. It uses AWS SDK for JavaScript v3 against the official Yandex endpoint and keeps document authorization, quarantine keys, short-lived presigned URLs and release checks in the provider-neutral `storage-adapter.js`.

Backend-only environment configuration:

- `DOCUMENT_STORAGE_PROVIDER=yandex_s3`
- `DOCUMENT_STORAGE_BUCKET` — private bucket name.
- `DOCUMENT_STORAGE_ACCESS_KEY_ID` — service-account static access key ID.
- `DOCUMENT_STORAGE_SECRET_ACCESS_KEY` — service-account secret access key; secret manager only.
- `DOCUMENT_STORAGE_ENDPOINT` — optional; if supplied, must equal `https://storage.yandexcloud.net`.
- `DOCUMENT_STORAGE_REGION` — optional; if supplied, must equal `ru-central1`.

The endpoint and region default to the official Yandex values. The adapter rejects unknown providers, incomplete credentials, non-Yandex endpoints and other regions. It does not expose credentials or object keys to browser clients. Do not commit credentials, place them in frontend configuration, or send them through chat.

#### Mandatory quarantine write protection

The upload adapter signs every quarantine PUT with `If-None-Match: *`, so a valid upload URL can create its object only when that key does not already exist. Yandex Object Storage supports this conditional-write header, but the provider documents that conditional writes are optional unless a bucket policy enforces them. Before enabling uploads, add an explicit bucket-policy **Deny** for `s3:PutObject` to the `quarantine/*` prefix whenever `s3:if-none-match` is absent. Keep the rule scoped to `quarantine/*`; do not apply this particular condition to `documents/*`, where the backend uses server-side CopyObject during approved publication.

For the current bucket, the policy statement to add is:

```json
{
  "Effect": "Deny",
  "Principal": "*",
  "Action": "s3:PutObject",
  "Resource": "arn:aws:s3:::obektika-documents-2026/quarantine/*",
  "Condition": {
    "Null": {
      "s3:if-none-match": "true"
    }
  }
}
```

This is an additional deny rule, not a complete bucket policy. Preserve the existing least-privilege allow rules. After applying it, verify with synthetic data that the signed upload with `If-None-Match: *` succeeds once, a second PUT to the same key fails with `412 Precondition Failed`, and the backend can still copy an approved test object from `quarantine/` to `documents/`. Do not enable real uploads until these checks pass.

Document publication is serialized per document version with a PostgreSQL session-level advisory lock. The lock is acquired with `pg_try_advisory_lock`; a concurrent publisher receives HTTP 409 (`DOCUMENT_PUBLICATION_IN_PROGRESS`) without reading or mutating storage. The lock is held across the private object copy, database availability commit and quarantine cleanup, then explicitly released. If lock release fails, the database connection is discarded rather than returned to the pool. This uses PostgreSQL's existing advisory-lock facility and requires no schema migration. The quarantine source is deleted only after the database confirms publication; failed copy, verification or commit leaves the source available for retry.

Publication is now bound to the exact SHA-256 digest recorded by the malware scan. The repository returns the stored `sha256_hex` with the publication intent; immediately before copying, the storage adapter streams the quarantine object and recomputes its digest. After the copy, it independently streams and hashes the private destination. Both byte length and SHA-256 must match the scan record. The same destination-byte verification is performed on idempotent publication retries. A mismatch fails closed and leaves the quarantine source intact. This check is defense in depth: the bucket-level conditional-write deny rule for `quarantine/*` remains mandatory to prevent a presigned client upload from replacing an object after scanning.

Yandex Object Storage documents `aws:kms` as its explicit S3 server-side-encryption option; this test bucket has no KMS key configured, so the adapter intentionally omits the AWS `AES256` header. The generic adapter retains its existing default for other compatible providers.

The scanner is disabled by default. Enabling the S3 provider alone does not enable uploads. A ClamAV adapter is now available through `functions/api/clamav-scanner.js` and is wired to the private quarantine-object stream. It remains disabled unless `DOCUMENT_SCANNER_PROVIDER=clamav` and an explicitly configured supported S3 provider are both present. Selectel is the primary provider; Yandex remains an explicitly selected legacy alternative.

**Temporary no-antivirus mode with automatic release:** when private storage is configured and the scanner is disabled, the API can accept uploads into the private `quarantine/` prefix. The backend verifies the stored object, streams its bytes, calculates SHA-256, checks the file signature against the declared MIME type, and enforces the 15 MB limit and expected byte count. It records `scan_status=not_scanned` (never `clean`) and an immutable `scan.skipped` audit event. Eligible files are automatically copied to the private `documents/` prefix and made available only to authorized participants of the relevant deal; there is no per-file administrator approval or publish step. An administrator can block participant access to an individual document in exceptional cases. A `not_scanned` file is still untrusted because signature/MIME/hash checks do not detect all malware. Keep the bucket private and use synthetic documents during initial integration.

Additional backend-only scanner settings:
- `DOCUMENT_SCANNER_PROVIDER=clamav`
- `CLAMAV_HOST` — private DNS name or private IP of the ClamAV daemon.
- `CLAMAV_PORT` — optional TCP port; defaults to `3310`.
- `CLAMAV_TIMEOUT_MS` — optional scan timeout; defaults to 30000 ms.

The scanner streams bytes from the private quarantine object directly to Clamd using INSTREAM, computes SHA-256, checks the file signature against the declared MIME type, enforces the 15 MB limit and requires the actual byte count to match the storage metadata. Only the exact ClamAV `stream: OK` response is considered clean; FOUND is infected, and malformed responses, connection failures and timeouts fail closed.

**Network requirement:** Clamd's raw TCP interface is not an authenticated public API. Never expose port 3310 to the public internet. Place the daemon on a private network reachable only from the backend, or use a properly secured private tunnel/gateway. Confirm that the selected serverless/container host permits outbound TCP to that private endpoint before enabling this setting. Maintain ClamAV signature updates and daemon resource limits.

The scanner is still not enabled in the live runtime because no private ClamAV endpoint has been provisioned or tested. Do not set these variables until the private service is deployed and an end-to-end synthetic upload/scan/review test succeeds. The test suite uses synthetic data and a local fake daemon; it does not contact a live S3 provider or a real ClamAV service.

For browser-direct presigned uploads, configure the provider-specific CORS rule on the selected bucket before testing from a browser. Selectel is the primary provider: use `backend/selectel-s3-cors.json`. The legacy Yandex adapter uses `backend/yandex-object-storage-cors.json`. Review the exact origin list against the actual deployed frontend domains before applying the matching file. Allowed origins (exact match): `https://iosifdashkevich.github.io`, `https://obektika.ru`, `https://www.obektika.ru`, `https://partner.obektika.ru`, `https://company.obektika.ru`, `https://admin.obektika.ru`. Allowed method: `PUT` only. Allowed request headers: `Content-Type` and `If-None-Match`. No wildcard origin. Do not add `Content-Length` to the browser's `requiredHeaders`: browsers control that forbidden request header and set it from the file body. The backend still binds the expected length into the upload intent and verifies the stored object's actual length after upload. The signed request uses `If-None-Match: *` to prevent overwriting a quarantine key, so that header must be permitted by bucket CORS. No response headers need to be exposed for the current flow. Before real-data use, scope `storage.editor` to this bucket rather than inheriting it from the whole folder, review Russian personal-data localization and backups, and verify retention/deletion controls.


### Yandex setup and cost controls

For the first synthetic-data test, create one dedicated bucket in the `ru-central1` region and one dedicated service account. Assign `storage.editor` **to that bucket only**, not to the folder or cloud. This role is needed by the current lifecycle because the backend reads metadata, uploads quarantine objects, copies approved objects and deletes objects during controlled cleanup. Do not assign `storage.admin` to the runtime service account. Yandex documents bucket-level role assignment and the scope of `storage.editor` in its access-management guide.

Yandex recommends IAM-token authentication as the more secure S3 API option. The current adapter uses a static access key held only in backend secrets; this is a deliberate first integration path, not a claim that static keys are the strongest available option. A later hardening pass can replace it with short-lived/ephemeral credentials without changing the provider-neutral document lifecycle.

The free monthly allowance is limited: 1 GB of standard storage, 10,000 PUT/POST/PATCH/LIST operations and 100,000 GET/HEAD/OPTIONS operations. Usage beyond those allowances is billed at the applicable rates. A free allowance is not an unlimited free cloud account. Set a billing budget/alert before creating cloud resources and keep the first tests small and synthetic.

Official provider references:
- S3 API endpoint, authentication and service-account setup: https://yandex.cloud/ru/docs/storage/s3/
- Assigning a role to one bucket: https://yandex.cloud/ru/docs/storage/operations/buckets/iam-access
- Object Storage role capabilities: https://yandex.cloud/ru/docs/storage/security/
- Current free monthly allowance and billing rules: https://yandex.cloud/ru/docs/billing/concepts/serverless-free-tier


### Expired quarantine upload cleanup
- Newly issued upload URLs persist their expiry. A cleanup worker must wait until the signed URL expiry plus the 15-minute completion grace has passed.
- The repository exposes bounded candidate listing, a fresh DB-time eligibility check, and an audited one-way transition from `pending_upload` to `failed`.
- Cleanup and upload completion/publication share the same per-document-version PostgreSQL advisory lock. The worker must re-check eligibility under that lock before deleting only the `quarantine/` object; then it records the failed state. If the database write fails after deletion, the same idempotent delete can be retried.
- The orchestration module is not scheduled or exposed as a public route. Configure a trusted scheduler and private runtime credentials before invoking it. No bucket deletion lifecycle policy is enabled.


### Running the quarantine cleanup worker
The worker can be invoked as a one-shot scheduled process after the selected S3 storage, the required database migrations, and backup/localization gates are approved. Antivirus is not a prerequisite for the agreed synthetic pilot; uploads without a configured scanner remain explicitly marked `not_scanned`:
```sh
npm run cleanup-document-uploads
```
It requires the same backend-only PostgreSQL, PII encryption/HMAC, and configured S3 provider environment variables as the API. It exits non-zero if the private storage provider is not configured. Schedule it from a trusted private job runner (for example, a private cloud job/cron); do not expose it as an unauthenticated HTTP endpoint. Start with a 15-minute grace period and bounded batches; monitor the JSON summary and retry failures. The command is not currently scheduled or enabled. It cleans expired `pending_upload` intents and retries deletion of quarantine copies after successful publication. The published `documents/` object remains authoritative; quarantine deletion is recorded only after the private delete succeeds. Infected/rejected objects remain excluded until a separate legally approved retention period and evidence-preservation policy are defined.


### Cleanup worker input and deletion-scope hardening
- Batch size and expiry grace are now strict bounded integers: 1–500 candidates and 1–1440 minutes. Invalid environment values fail before the database pool is opened; malformed direct worker options fail before candidate listing.
- Every candidate identity must be a UUID, and the fresh database object key must exactly equal `quarantine/{documentId}/{versionId}`. A valid-looking quarantine key for a different document/version is rejected before storage deletion.
- The worker validates the injected clock before writing the expiry audit timestamp. Failures after object deletion remain retryable because the database state is not marked failed unless the audited transition succeeds.
- These checks further constrain the private cleanup process; they do not enable or schedule it, change bucket policy, or authorize document retention/deletion outside expired pending uploads.

### Retryable published-quarantine cleanup
- The completion endpoint attempts immediate deletion of the quarantine source after the published private `documents/` copy is committed.
- If deletion or its database acknowledgement fails, the document remains available from the published key and the cleanup worker retries the exact `quarantine/{documentId}/{versionId}` object under the same per-version advisory lock used by upload completion.
- A database timestamp and immutable audit event are written only after the delete succeeds. Repeating an S3 delete is safe; no published object is removed by this worker.


### S3 bucket versioning gate for cleanup
- Before enabling the cleanup worker, verify the selected provider bucket's versioning state in its control panel/API and record it in the infrastructure checklist. For Selectel, the primary provider, confirm that versioning is disabled; only then set `DOCUMENT_STORAGE_VERSIONING_MODE=disabled` in the backend environment.
- A plain S3 `DeleteObject` request against a versioned bucket may create a delete marker while retaining the prior object version. Therefore a successful delete response alone is not proof of physical erasure.
- Until a version-aware deletion workflow, retention rules and evidence policy are approved and tested, the cleanup worker must only be enabled against a bucket confirmed to have versioning status `VERSIONING_DISABLED`. `VERSIONING_SUSPENDED` is not sufficient when historical object versions exist: ordinary DeleteObject may leave prior versions retained. Do not enable versioning as an ad-hoc recovery measure; provider-specific versioning behavior must be reviewed before any change.
- This is a manual infrastructure gate; no bucket setting has been read or changed by this code update. No Selectel settings are changed by application code.


### Storage deletion capability boundary
- The provider-neutral storage adapter now permits privileged deletion only for exact UUID-shaped `quarantine/{documentId}/{versionId}` keys. It rejects the `documents/` prefix even for privileged callers. The current call sites (expired-upload cleanup and post-publication quarantine cleanup) operate only on quarantine objects.
- This is an application-level boundary, not a substitute for bucket IAM. The runtime service account and bucket policy must still be scoped to the minimum required actions.
- For physical deletion by ordinary `DeleteObject`, verify the bucket is `VERSIONING_DISABLED`, not merely suspended. If versioning was ever enabled, version-specific erasure requires a separate version-aware process and approved retention policy.


### Rejected-document retention policy boundary — 2026-12-11
- Added a pure, fail-closed retention eligibility evaluator for malware-rejected and administrator-rejected document versions.
- It requires an explicitly enabled and approved policy, a named approver, an explicitly recorded legalHold=false, a valid terminal-state timestamp, and an explicitly configured duration for the relevant class. No retention period is assumed by default.
- Malware-rejected objects anchor retention to the scan completion timestamp; administrator-rejected objects anchor it to the recorded review decision timestamp.
- The evaluator only returns whether an item may enter a separate administrator retention review. It explicitly never authorizes deletion. Any eventual erasure must be a distinct audited action after legal/evidence review and a version-aware storage decision.
- Added tests for active/unknown holds, missing approval/duration/anchor, future approval, active periods, terminal-state selection and the non-deletion boundary.
- This is an isolated policy primitive, not connected to the live API, database or cleanup worker. No retention schedule, legal hold, migration, cloud setting, scheduler, object deletion or production behavior has been enabled. A legally approved schedule and persistent hold metadata remain prerequisites for integration.


### Retention candidate integrity checks — 2026-12-11
- The isolated retention evaluator now additionally requires a valid document UUID and version UUID, an exact `quarantine/{documentId}/{versionId}` key match, `upload_status=quarantined`, and a well-formed 64-character SHA-256 digest.
- This prevents an available/published object, a mismatched storage key, or an unbound/invalid object digest from entering the administrative retention-review queue even if other policy fields appear eligible.
- These are in-memory evaluator checks only; the evaluator remains disconnected from database queries, API routes and deletion workers. No storage operation or deletion capability was added.


### Independent retention disposition guard — 2026-12-11
- Added a separate pure validator for the administrator's disposition after a rejected document becomes eligible for retention review.
- Requires a currently eligible review case, an enabled versioned policy, a reviewer identity distinct from the policy approver, a valid non-future decision timestamp, explicit legalHold=false, a UUID audit-event reference, and an allowlisted disposition/reason-code pair.
- Supported dispositions are retain, legal_review, and approve_erasure_review. The last one is explicitly only a review outcome and still returns deletionAuthorized=false; a distinct future erasure authorization and version-aware storage workflow would be required.
- Added regression coverage for independence, policy version, legal hold, timestamps, audit reference, reason/disposition consistency, and the non-deletion boundary.
- The module is isolated and is not connected to DB/API/storage or any scheduler. No legal retention period is assumed and no deletion, migration, cloud setting or production behavior is enabled.


### Client email OTP — historical pre-implementation note (12 Dec 2026)

This section records the state before the staged OTP implementation below and is retained for audit history. Its statements that client email was optional and that no OTP route or challenge table existed are superseded by the current implementation.

- The current `client_processing` flow requires a client email and six-digit OTP. The code is requested through `POST /consent/otp/request` and is checked and consumed atomically with the consent evidence by PostgreSQL.
- Client-supplied flags such as `emailOtpVerified` or `verification_method='email_otp'` are not trusted. Only successful server-side challenge consumption records `email_otp`.
- Company-transfer consent confirmation and assignment remain fail-closed until a separate OTP path uses the client's already verified stored email.
- Account email-verification and password-reset tokens remain separate and must not be reused for client consent.
- Keep consent templates inactive and `PERSONAL_DATA_INTAKE_ENABLED=false` until legal, deployment, localization, infrastructure and security gates are closed.


### Client consent OTP foundation (12 Dec 2026)

- Added an additive challenge registry migration at `20261212_otp_client_consent_email_challenges.sql`. It stores only keyed email/code hashes, request/purpose and optional lead/company bindings, expiry, attempt/resend counters, and consumption/invalidation timestamps.
- Added an isolated delivery service in `client-consent-otp.js`: six-digit cryptographically generated codes, ten-minute TTL, domain-separated HMAC, neutral response shape, and invalidation on failed or ambiguous NotiSend delivery.
- Runtime now wires the dedicated client-consent OTP service to the existing NotiSend adapter. The public consent page has an email/code request-and-confirmation UI; the API exposes a neutral `POST /consent/otp/request` route and requires email plus six-digit OTP on `POST /consent/confirm`.
- PostgreSQL confirmation checks the keyed email/code hashes, records failed attempts, invalidates after five failures, and consumes the valid challenge in the same transaction that writes the lead and immutable consent evidence. The evidence records `email_otp` only after successful server-side consumption.
- Challenge issuance is serialized per consent request and by a transaction-scoped PostgreSQL advisory lock on the keyed email. It is limited to four challenges per request/hour and five challenges per keyed email/hour across different requests. The migration includes an index for the keyed-email rate-limit lookup.
- Integration coverage exercises wrong-code accounting, concurrent confirmation attempts (only one can consume the challenge), and successful atomic consent persistence. Repository tests cover the cross-request email limit and advisory-lock ordering.
- This remains a staged implementation, not permission to process real personal data: `PERSONAL_DATA_INTAKE_ENABLED=false`, no production migration/deploy, no live email delivery test, and no legal consent-template activation. Company-transfer OTP remains fail-closed until it uses the client's already verified stored email and its own atomic consumption path.
- CI verifies the automated implementation with synthetic data only. Before live intake, still require legal review, published/verified consent pages, infrastructure/localization approval, and a controlled NotiSend delivery test. Do not apply this migration to production or enable intake until those gates are closed.

### Consent confirmation safety correction — historical protection, superseded for client_processing (12 Dec 2026)

- The initial safety correction blocked both consent purposes because link possession alone did not prove mailbox control.
- The subsequent staged OTP implementation supersedes that blanket block for `client_processing` only: valid email OTP is now verified and consumed in the same transaction that writes the lead and immutable consent evidence.
- `company_transfer` remains fail-closed; it must use the client's already verified stored email and its own atomic challenge consumption.
- Client-supplied flags such as `emailOtpVerified` or `verification_method='email_otp'` remain untrusted. The PostgreSQL repository is the authority for successful verification.
- `PERSONAL_DATA_INTAKE_ENABLED=false` remains mandatory until legal and infrastructure gates are approved.
