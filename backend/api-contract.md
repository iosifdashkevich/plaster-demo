# PLASTER PARTNERS API contract

Status: API contract for the release implementation. Backend routes and tests exist in this branch; live deployment, production configuration and data-processing readiness must be verified independently.

## Public endpoints
- `GET /health` — service readiness only; no secrets or infrastructure details.
- `POST /partner-applications` — partner's own application. It accepts only a valid, unexpired, server-signed partner-consent receipt bound to the applicant name/email, active template version/hash and rendered text hash. The receipt nonce is single-use and is consumed atomically with the application and immutable consent evidence. This is distinct from a client referral consent and must not be treated as evidence of client consent.
- `POST /partner-leads` — remains disabled (`503 CLIENT_CONSENT_FLOW_NOT_CONFIGURED`); a partner cannot submit client identifiers or attest on the client's behalf. Use `POST /partner/consent-requests` instead: authenticated active partner creates a 24-hour one-time link without sending client PII. The raw token is returned once; only its HMAC hash is stored.
- `POST /consent/preview` — public, rate-limited read-only preview. The opaque token is sent in the POST body, not the URL path/query; preview does not consume the token. It returns the purpose, immutable text version/hash and recipient snapshot where applicable.
- `POST /consent/otp/request` — anti-enumerating OTP request. For `client_processing`, the client supplies the email that will be stored with the new lead. For `company_transfer`, the server ignores any browser-supplied email and sends the code only to the email decrypted from the existing lead; the challenge is bound to the exact request, lead and company. Codes are stored only as keyed hashes, expire after 10 minutes and allow at most five attempts.
- `POST /consent/confirm` — client-origin confirmation. Requires explicit consent, exact version/hash and a valid email OTP for both purposes; token and OTP are consumed atomically with the immutable evidence record. For processing consent, the lead and evidence record are created in one transaction. For company transfer, the submitted name and keyed phone hash are checked against the existing lead and the exact recipient snapshot is recorded. `email_otp` demonstrates control of the stored email address; it is not represented as conclusive proof of legal identity. A separate high-entropy revocation/access credential is returned once and stored only as an HMAC hash.
- `GET /admin/leads/{id}/consents` — administrator-only view of the immutable consent records associated with one lead.
- `POST /consent/record` — client-facing, rate-limited evidence lookup using the separate high-entropy revocation/access credential in the POST body. Returns the decrypted exact text snapshot and non-contact metadata; it does not expose phone/email ciphertext or plaintext.
- `POST /consent/revoke` — requires the separate credential and explicit `confirm:true`. In one transaction it appends `consent.revoked`, changes the record to revoked, records an audit event and consumes the credential once. The same credential can still be used to view the record after revocation.
- `POST /consent/record` — returns the exact consent text snapshot, hashes, recipient and grant/revocation status to a client presenting the separate revocation/access credential. The credential remains read-only after it has been used to revoke.
- `POST /consent/revoke` — requires explicit confirmation and the separate credential; appends the revocation event before changing the consent status, then consumes the revocation action. Possession of this credential is not identity verification.
- `GET /partner/profile` — authenticated active partner; returns own partner ID, name, city, partner role, account status and referral code. Partner scope is derived from the session, never a request parameter.
- `GET /partner/overview` — authenticated active partner; server-side aggregate counts across all of that partner's referrals, grouped by status. Scope comes only from `principal.partnerId`; browser-supplied partner IDs are ignored. The response contains counts only, never client identifiers.
- `GET /partner/leads` — authenticated active partner, lists only referrals owned by the authenticated partner. The repository query MUST be scoped by `principal.partnerId`; a browser-supplied partner ID is never trusted. Response contains no client direct identifiers or encrypted fields.

## Partner application consent

- `POST /partner-application-consent/preview` — public, no PII in request; returns only the single active partner-application consent version, template SHA-256 and full text. Returns `503 PARTNER_APPLICATION_E_CONSENT_NOT_CONFIGURED` when no legally approved active template exists.
- `POST /partner-application-consent/accept` — requires the applicant's explicit checkbox action plus the displayed name/email and active template version/hash. The server personalizes the exact text, computes its SHA-256, binds the receipt to keyed name/email hashes, template/text hashes and server time, and returns a short-lived signed receipt. It does not create an application or persist the applicant's full data by itself.
- `POST /partner-applications` — accepts an application only when `PERSONAL_DATA_INTAKE_ENABLED=true` and a valid signed receipt is submitted. The server re-renders the exact active template, checks name/email and all hashes, and consumes the receipt nonce once. The application and immutable evidence are written in one transaction; evidence records `capture_method=server_signed_receipt`, checked state, server timestamp, template/text hashes, encrypted exact snapshot, keyed email hash and unique receipt nonce. The server never trusts a client-supplied text snapshot or capture method.
- Admin approval and invitation issuance require a matching immutable consent record for the application and applicant email hash. Legacy paper/checkbox applications without this evidence cannot receive a new invitation; ask the applicant to submit a new application through the electronic flow.

## Company endpoints
- POST /admin/companies — administrator creates a company tenant and company-role login. Password is hashed server-side; email is encrypted and HMAC-indexed. Deliver the password through a verified channel.
- GET /admin/companies — administrator-only company list.
- `PATCH /admin/companies/{id}/privacy-policy` — authenticated admin stores the company's official HTTPS privacy-policy URL in `companies.privacy_policy_url`; the change is audit-logged. The URL is shown to the client and copied into the immutable recipient snapshot. A changed URL invalidates outstanding consent requests at confirmation time.
- `POST /admin/leads/{id}/company-consent-request` — authenticated admin creates a separate 24-hour client link bound to the lead and exact active/verified company. Requires the stored HTTPS privacy-policy URL, verified representative, signed-contract clearance and commission terms. The URL is not accepted from the request body. Returns a link; does not assign or disclose the lead.
- `PATCH /admin/leads/{id}/company` — requires active OBEKTIKA processing consent and a separate active company-transfer consent bound to the exact lead and exact company. The repository checks the immutable recipient snapshot, company status, representative verification, contract clearance and commission terms, and requires `verification_method=email_otp` for the transfer consent. The OTP is sent only to the email already stored on the lead; this confirms control of that email address, not legal identity by itself. Real transfer remains disabled while `PERSONAL_DATA_INTAKE_ENABLED=false` and legal/infrastructure gates are open.
- GET /company/leads — company-role session only; returns only leads whose company_id equals the authenticated user's company ID. Client contact is revealed only after assignment. Company lead DTO includes the recorded consent version and timestamp. Company deal reports are append-only and preserve company, lead and partner IDs from the server-side assignment.
- GET /company/reports — active company-role session only; returns the authenticated company's own append-only deal reports, with amounts, report date, review status and administrator review note. Scope is derived from the session's company ID; another company's reports are never returned.
- PATCH /company/leads/{id} — company may accept a transferred lead into `in_progress`, record the contract stage as `contract`, close an `in_progress`/`contract` lead without a deal using a required reason, or confirm work completion by sending `status=paid` with `workCompleted=true`. In this company endpoint, `paid` is a legacy status label for completed work, not evidence of a customer payment. The query requires both lead ID and authenticated company ID; other-company or unassigned leads return not found.
- POST /company/leads/{id}/report — company appends an immutable report containing contact date, the single approved estimate/main-contract amount and a work-progress note. The API derives lead/company/partner attribution from the assigned lead and always persists `payment_amount=null` and `payment_date=null`; customer payment fields are not accepted as business facts.

## Administrator endpoints
- `POST /admin/login` — rate-limited login (same auth service as `/auth/login`).
- `POST /admin/logout` — revoke current session.
- `GET /admin/dashboard` — counters from persisted records.
- `GET /admin/leads?status=&q=&limit=&offset=` — administrator-only referral queue. Optional `q` searches city, object type and requested service using parameterized matching; it deliberately does not search decrypted client names or phone numbers. `GET /admin/leads/{id}/events` — administrator-only chronological status history from append-only `lead_status_events`; returns status transition, actor, timestamp and decrypted internal note to the admin session.
- `GET /admin/applications` — list and filter applications; response is an explicit safe-field projection, never raw database rows.
- `PATCH /admin/applications/{id}` — review/approve/reject; approval can create partner account. Status decisions are allowlisted. Repository implementation MUST perform a conditional/transactional state update using `allowedPreviousStatuses` and return `previousStatus`; on mismatch return `{ conflict: true, currentStatus }` without changing data. Approval must atomically create the partner record and partner user (or roll back the entire review). Duplicate approval must not create multiple accounts.
- `GET /admin/leads` — administrator-only list/filter with bounded pagination; explicit DTO may include client contact only for authorized admin review, never ciphertext/HMAC/internal DB fields.
- `PATCH /admin/leads/{id}` — administrator-only status review and internal note; repository MUST atomically verify current status against `allowedPreviousStatuses`, record reviewer/time, and append an immutable audit event in the same transaction.
- `POST /admin/leads/{id}/approve` — confirm uniqueness and partner attribution.
- `POST /admin/leads/{id}/transfer` — export/handoff only after approval; log actor/time.
- `GET /admin/partners?status=active|archived` — administrator partner directory, with archived records included only when requested.
- `DELETE /admin/partners/{id}` — archive partner account, disable login and revoke existing sessions; preserve leads, contracts, estimates and commission history.
- `PATCH /admin/partners/{id}/status` with `{ status: "active" }` — restore an archived partner, re-enable account login and revoke old sessions by incrementing token version.
- `PATCH /admin/partners/{id}` — partner status and profile.
- `GET /admin/contracts`, `POST /admin/contracts` — record agreement amount/status.
- `POST /admin/payments` — record actual paid amount; do not mark as paid automatically.
- `GET /admin/rewards`, `PATCH /admin/rewards/{id}` — accrual and payout tracking.
- `GET /admin/audit` — read-only append-only event history.

## Referral status flow
`submitted → duplicate_check → approved → transferred → in_progress → contract → paid → reward_due → reward_paid`
A new lead's initial status is recorded as an event with `old_status=null`, its initial status, partner actor and timestamp. Duplicate candidates start in `duplicate_check`; non-duplicates start in `submitted`. Lead transitions are enforced server-side and atomically by the repository: submitted → duplicate_check | rejected | needs_info; duplicate_check → approved | duplicate | rejected | needs_info; needs_info → duplicate_check | rejected; approved → transferred; transferred → in_progress; in_progress → contract | closed; contract → paid | closed; paid → reward_due; reward_due → reward_paid. Duplicate, rejected, reward_paid and closed are terminal. Every review/status change records actor, timestamp, prior/new status and note in the append-only audit log. The browser cannot assign itself to a partner or change reward rates. Application workflow: `pending_review → approved | rejected | needs_info`; `needs_info → pending_review | approved | rejected`; `approved` and `rejected` are terminal. The repository must enforce these transitions atomically, not merely rely on handler-side checks.

## Security requirements
- Node.js 22 serverless HTTP runtime with a least-privilege PostgreSQL database role.
- PostgreSQL primary storage must be hosted in a region that meets applicable Russian personal-data localization requirements before processing Russian citizens' real personal data.
- Browser access restricted to the exact GitHub Pages origin via CORS.
- Admin and partner auth use opaque random bearer tokens with server-side hashed session records, expiry and revocation; frontend token storage must be session-scoped and never in a URL.
- Passwords hashed with scrypt/Argon2id; secrets held in cloud secret storage/environment, never committed to GitHub.
- AES-256-GCM encryption for direct identifiers; HMAC-SHA-256 keyed phone hashes for duplicate checks.
- Rate limits, SmartCaptcha on public application form, consent timestamp/version, audit log, backups and deletion/retention policy.
- Never send unapproved leads to PLASTER. Partner users can access only their own referrals. Company users can access only leads assigned to their company tenant; company_id is derived from the authenticated user, never from request parameters. Attribution partner_id is immutable through company endpoints.

## Hosting and infrastructure constraints
The current architecture is GitHub Pages for the frontend, EthioDeploy for the Node.js API and PostgreSQL 16, and Selectel S3 (`ru-6`) as the deferred primary document-storage provider. The historical EthioDeploy API health route has responded, but this does not prove that the current release branch is deployed or that the public site is wired to it. The public domain was last observed serving an older frontend with missing consent/account pages. Do not assume Production matches this contract or enable personal-data intake until the current release is published and verified. Russian physical data/backup localization, processor agreements, retention, backup/restore and regulatory gates remain open. The earlier Yandex Cloud/YDB approach is paused and `schema.yql` is historical only. OBEKTIKA does not use Render.

## Admin approval and partner activation

1. Admin reviews a partner application through `PATCH /admin/applications/{applicationId}` with `status=approved`.
2. In the same PostgreSQL transaction, the repository locks the application, issues a 32-byte random invitation token, persists only its keyed hash with a 72-hour expiry, marks the application approved, and records the audit event.
3. The API returns the invitation URL only to the authenticated admin. The raw token is not stored; the URL keeps it in the browser fragment (`#activate?token=...`) so it is not sent in the initial HTTP request or ordinary web-server access logs.
4. Admin copies the invitation and sends it through an approved channel. The NotiSend adapter and email-auth flow exist in the release branch, but production credentials and actual delivery remain disabled until the final email-integration stage.
5. Applicant opens `partner.html` from the invitation, chooses a password (minimum 12 characters), and submits `POST /partner-activation`.
6. The repository locks the invitation row, checks it is unconsumed and unexpired, creates the user and active partner record, consumes the invitation and writes audit data in one transaction. Password is stored as a scrypt hash; invitation token is stored as HMAC only.
7. Partner then signs in through `POST /auth/login`. The API returns an opaque session token; partner endpoints derive partner scope from the authenticated session, never from browser-supplied partner IDs.

Invitation TTL: 72 hours. Reuse/expiry is rejected. Admin approval and activation are backend capabilities; the static GitHub Pages forms are not connected until the backend API is deployed and configured.
Admin can reissue a lost/expired link with `POST /admin/applications/{applicationId}/invitation`. Only an approved application is eligible. The transaction revokes all previously unconsumed invitations for that application, creates a new 72-hour invitation, and records the reissue in the audit log. The new raw token is returned only to the authenticated admin.

## Company handoff and attribution
1. Admin reviews a lead and approves it.
2. Before assignment, the administrator creates a separate company-transfer consent request for one approved lead and one active, verified company. The immutable consent snapshot includes the recipient's legal name, INN, address and HTTPS privacy-policy URL, plus the exact lead summary (city, object type and requested service) shown to the client; the lead-summary fields are encrypted at rest. The client confirms the exact recipient and enters their name/phone for comparison with the existing lead; the OTP is sent only to the email already stored on that lead. The challenge is bound to the exact lead/company and consumed atomically with the consent record. `email_otp` proves control of that email address, not legal identity by itself. Admin attestation, a paper-reference string, or a code sent to a newly supplied email cannot replace client consent.
3. The transaction locks the lead, assigns company_id and timestamp, changes status to transferred, and appends status and audit records. Partner attribution remains the original partner_id.
4. The assigned company sees the lead's client contact in its separate cabinet and may accept it into work or decline it with a reason.
5. The company cannot reassign the lead, alter partner attribution, delete the lead, access another company's leads, or set reward rates.
6. The company can append contact/progress reports with the approved estimate/main-contract amount, accept or decline the assigned lead, and confirm work completion. Customer payment amounts and dates are not collected. The separate company-to-OBEKTIKA commission receipt and OBEKTIKA-to-partner distribution ledgers are administered in the admin cabinet. Company employee subaccounts remain out of scope.

The company portal is company.html. It uses the same server API and session-scoped bearer token as the other cabinets; no local demo records are used.


## Company deal reporting
Company reports are stored in `company_deal_reports` with `review_status=pending_review`. The company may submit a contact timestamp, the single approved estimate/main-contract amount and a work-progress note. The API explicitly stores `payment_amount=null` and `payment_date=null`, even if legacy payment fields are sent by a client. Customer payments are outside OBEKTIKA's commission settlement workflow and are never used to calculate, authorize, delay or reconcile company commission receipts or partner distributions. The administrator reviews report facts; review does not itself create a commission receipt or partner payout.


## Administrator review of company reports
An administrator may review a submitted company report with `PATCH /admin/company-reports/{reportId}` and status `confirmed` or `disputed`. A dispute requires a reason (at least 3 characters). Review is allowed only from `pending_review`; repeat review attempts return a conflict. The original submitted report facts remain immutable. Review metadata and an audit event record the reviewer and timestamp. Confirming a report means the submitted information was reviewed; it does not verify bank receipt, update canonical lead payment totals, or accrue partner rewards.


## Legacy verified customer payments
`GET /admin/verified-payments` remains available to administrators for read-only access to historical customer-payment records. `POST /admin/verified-payments` returns HTTP 410 (`LEGACY_CUSTOMER_PAYMENT_FLOW_DISABLED`). OBEKTIKA does not receive or verify customer payments. The current commission workflow uses `company_commission_receipts` for money received from the construction company and `partner_commission_distributions` for actual partner payouts; these are separate from customer-payment history.

## Document registry and automatic private file lifecycle

The additive document registry, role-scoped upload/download routes and automatic release workflow are implemented in the draft branch. The migrations remain unapplied and the runtime storage adapter remains disabled until private Yandex storage configuration and rollout gates are approved.

- `GET /admin/documents?limit=&offset=` — administrator-only document inventory.
- `PATCH /admin/documents/{documentId}/access` — administrator-only access block/unblock; the optional reason is encrypted and the action is audited.
- `GET /partner/documents?limit=&offset=` — active partner's own shared lead documents only. Partner identity is derived from the authenticated session.
- `GET /company/documents?limit=&offset=` — active company's own registration/authority documents; after representative verification, also its OBEKTIKA agency agreement and documents only for leads assigned to the authenticated company.
- `POST /documents/upload-intents` — creates a tenant-scoped upload intent and short-lived private quarantine target.
- `POST /documents/{documentId}/versions/{versionId}/complete-upload` — verifies the stored object, hashes its bytes, records `clean`, `rejected` or `not_scanned`, and automatically releases eligible versions to the private document prefix. A missing antivirus scanner is never represented as a clean scan.
- `GET /documents/{documentId}/versions/{versionId}/download` and the admin-only download route — issue short-lived private download URLs after server-side role, tenant, availability and access-block checks.
- Metadata DTOs must not include storage keys, file hashes, encrypted notes, provider credentials, signed URLs or file bytes. No public/local-storage fallback is permitted. Production binary operations remain disabled until the private provider configuration is explicitly approved.


## Canonical estimate and main-contract amount — mandatory invariant

OBEKTIKA has exactly one approved base amount for the main deal: the administrator-approved estimate is the main contract amount. These are two labels for the same value, not separate financial indicators. All commission accruals, partner rewards, platform revenue, customer-payment thresholds, and full-payment checks use this single approved amount. Company reports must submit one amount (the canonical `contractEstimateAmount` field); the API mirrors it into legacy `estimateAmount`/`contractAmount` storage projections for compatibility. Legacy callers may send both fields only when both values are present and identical. A partial pair or different values is rejected. PostgreSQL independently rejects direct-SQL report inserts/updates that do not match the approved `leads.contract_amount`. Additional work, addenda, upgrades, and any amounts above the approved estimate/main contract are excluded from all partner and platform commission calculations. They must never change the canonical base, accrued commission, payment cap, or payout amounts.
