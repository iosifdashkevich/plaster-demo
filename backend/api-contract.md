# PLASTER PARTNERS API contract

Status: design specification. No live endpoint is deployed yet.

## Public endpoints
- `GET /health` — service readiness only; no secrets or infrastructure details.
- `POST /partner-applications` — partner's own application, requires consent version and server-side rate limit.
- `POST /partner-leads` — authenticated active partner; records a client recommendation only after explicit client consent.
- `GET /partner/leads` — authenticated active partner, lists only referrals owned by the authenticated partner. The repository query MUST be scoped by `principal.partnerId`; a browser-supplied partner ID is never trusted. Response contains no client direct identifiers or encrypted fields.

## Administrator endpoints
- `POST /admin/login` — rate-limited login (same auth service as `/auth/login`).
- `POST /admin/logout` — revoke current session.
- `GET /admin/dashboard` — counters from persisted records.
- `GET /admin/applications` — list and filter applications; response is an explicit safe-field projection, never raw database rows.
- `PATCH /admin/applications/{id}` — review/approve/reject; approval can create partner account. Status decisions are allowlisted. Repository implementation MUST perform a conditional/transactional state update using `allowedPreviousStatuses` and return `previousStatus`; on mismatch return `{ conflict: true, currentStatus }` without changing data. Approval must atomically create the partner record and partner user (or roll back the entire review). Duplicate approval must not create multiple accounts.
- `GET /admin/leads` — administrator-only list/filter with bounded pagination; explicit DTO may include client contact only for authorized admin review, never ciphertext/HMAC/internal DB fields.
- `PATCH /admin/leads/{id}` — administrator-only status review and internal note; repository MUST atomically verify current status against `allowedPreviousStatuses`, record reviewer/time, and append an immutable audit event in the same transaction.
- `POST /admin/leads/{id}/approve` — confirm uniqueness and partner attribution.
- `POST /admin/leads/{id}/transfer` — export/handoff only after approval; log actor/time.
- `GET /admin/partners` and `PATCH /admin/partners/{id}` — partner status and profile.
- `GET /admin/contracts`, `POST /admin/contracts` — record agreement amount/status.
- `POST /admin/payments` — record actual paid amount; do not mark as paid automatically.
- `GET /admin/rewards`, `PATCH /admin/rewards/{id}` — accrual and payout tracking.
- `GET /admin/audit` — read-only append-only event history.

## Referral status flow
`submitted → duplicate_check → approved → transferred → in_progress → contract → paid → reward_due → reward_paid`
Lead transitions are enforced server-side and atomically by the repository: submitted → duplicate_check | rejected | needs_info; duplicate_check → approved | duplicate | rejected | needs_info; needs_info → duplicate_check | rejected; approved → transferred; transferred → in_progress; in_progress → contract | closed; contract → paid | closed; paid → reward_due; reward_due → reward_paid. Duplicate, rejected, reward_paid and closed are terminal. Every review/status change records actor, timestamp, prior/new status and note in the append-only audit log. The browser cannot assign itself to a partner or change reward rates. Application workflow: `pending_review → approved | rejected | needs_info`; `needs_info → pending_review | approved | rejected`; `approved` and `rejected` are terminal. The repository must enforce these transitions atomically, not merely rely on handler-side checks.

## Security requirements
- Yandex Cloud Functions Node.js 22; service account with least-privilege access to the YDB database.
- YDB Serverless in a Russian region for primary storage of Russian citizens' personal data.
- Browser access restricted to the exact GitHub Pages origin via CORS.
- Admin and partner auth use opaque random bearer tokens with server-side hashed session records, expiry and revocation; frontend token storage must be session-scoped and never in a URL.
- Passwords hashed with scrypt/Argon2id; secrets held in cloud secret storage/environment, never committed to GitHub.
- AES-256-GCM encryption for direct identifiers; HMAC-SHA-256 keyed phone hashes for duplicate checks.
- Rate limits, SmartCaptcha on public application form, consent timestamp/version, audit log, backups and deletion/retention policy.
- Never send unapproved leads to PLASTER. Partner users can access only their own referrals.

## Free-tier constraints
Yandex Cloud currently publishes monthly free quotas for Cloud Functions, API Gateway and YDB. Quotas are not a hard spending cap: usage beyond the free allowance can be billed. A billing account is required to create cloud resources. Do not deploy or connect real data until the owner confirms the billing/overage risk and cloud account setup.
