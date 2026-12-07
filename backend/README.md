# PLASTER PARTNERS backend

## Current implementation status

The repository now contains the first Node.js 22 API handler:
- `functions/api/handler.js` — request routing, input limits, JSON validation, CORS allowlist, fail-closed storage check, partner authorization contract, application and lead intake.
- `functions/api/handler.js` provides administrator-only application queue/review and lead queue/review routes. Filters and decisions are allowlisted, pagination is bounded, and responses use explicit DTO projections. Partner lead listing is scoped exclusively to the authenticated partner ID.
- `functions/api/application-workflow.js` and `functions/api/lead-workflow.js` define server-side status transitions. The repository must atomically validate actual persisted status and append audit events.
- `functions/api/handler.test.js` — built-in Node test suite.
- `functions/api/security.js` — AES-256-GCM field encryption, keyed HMAC contact lookup, scrypt password hashes, opaque session token utilities.
- `functions/api/security.test.js` — security primitive tests.
- `functions/api/auth.js` — password login, opaque bearer sessions, role checks, partner/admin guards, logout/revocation.\n- `functions/api/postgres-auth-store.js` — PostgreSQL-backed user lookup and session persistence/revocation for `createAuthService()`; partner status is read from the partner row on every authentication.\n- `functions/api/postgres-repository.js` also provides `getPartnerProfile(partnerId)`; `GET /partner/profile` returns the authenticated partner's referral code and profile fields without exposing contact ciphertext.
- `functions/api/auth.test.js` — authentication and session tests.
- `functions/api/handler.js` exposes `POST /auth/login` (also `/admin/login`) and `POST /admin/logout`.
- `functions/api/package.json` — package and test command.


Note: `schema.sql` is a provider-neutral PostgreSQL reference schema aligned with the API encryption and lead status model. It is not deployed and must not be applied before choosing/approving a host. It is not the YDB migration. `schema.yql` remains the YDB schema for the paused Yandex deployment.

The handler now encrypts names and contact fields before passing records to persistence; only keyed HMAC values are used for duplicate lookup. Referral tokens are stored as keyed hashes, never raw values. The YDB schema has been aligned with application city, lead referral/service fields, and session token version. It deliberately returns `503 SERVICE_NOT_CONFIGURED` until a persistent YDB repository and security keys are injected. It does not write personal data to memory, browser storage, or a mock database. It is not yet a deployed or operational API.

Run tests locally from `backend/functions/api`:
```sh
npm test
```

## Target architecture

- GitHub Pages: public site and responsive partner/admin interface.
- Yandex Cloud API Gateway: HTTPS API.
- Yandex Cloud Functions Node.js 22: API and access control.
- YDB Serverless in a Russian region: primary records and personal data.

## Release blockers (real data must remain disabled)

1. Implement and connect YDB repository operations and migrations.
2. For the selected production provider, connect `auth.js` to its persistent user/session stores and provision the first administrator through a secure one-time bootstrap (never commit credentials). The PostgreSQL user/session store is implemented as a reference adapter but not wired into a deployed service.
3. Implement and connect the persistent repository operations for application/lead intake, admin review, duplicate matching, audit events and partner-scoped queries; enforce all status changes in transactions.
4. Configure server-side rate limiting and anti-bot protection.
5. Confirm data-controller details, privacy notice/consent wording, retention/deletion policy and Russian personal-data compliance.
6. Deploy in the owner's Yandex Cloud account and test the live API end-to-end.

No cloud resources have been created by this work. Yandex Cloud free quotas are not a hard spending cap; over-quota usage may be billed. Do not provision resources until the owner confirms the account and billing risk.

## iPhone-only workflow

Code changes can be made through the connected GitHub integration. Cloud account creation, authorization and billing confirmation require the owner's authenticated cloud session. Never send passwords, private keys or service-account JSON in chat.

## Existing pages — keep URLs unchanged

- Landing: https://iosifdashkevich.github.io/plaster-demo/
- Partner cabinet: https://iosifdashkevich.github.io/plaster-demo/partner.html
- Admin panel: https://iosifdashkevich.github.io/plaster-demo/admin.html

The partner and admin pages remain prototype interfaces until connected to this backend. They are public static pages; do not enter real partner/client personal data there.

## Existing backend specifications

- `api-contract.md`: endpoint and security contract.
- `schema.yql`: initial YDB table schema.
- `../docs/partner-onboarding-and-lead-flow.md`: approved partner and referral workflow.

## PostgreSQL adapter (implemented, not connected)

- `functions/api/postgres-repository.js` implements a pg-compatible repository for application intake/review, lead intake, duplicate-candidate locking by keyed phone hash, partner-scoped lead reads, admin lead queue and transactional status/audit updates.
- `functions/api/postgres-repository.test.js` covers persisted-status locking and conflict behavior.
- The adapter expects a configured PostgreSQL `Pool` and the existing encryption service to be injected. It does not open a connection, read secrets, or deploy a database by itself.
- `postgres-auth-store.js` provides user/session store methods compatible with `createAuthService()`; its tests cover user status, blocked partners, hash-only session records and revocation. These stores are not yet wired into a deployed handler.
- PostgreSQL is only a development/reference adapter at this point. It is not a decision to store Russian citizens' personal data outside the Russian Federation. Do not connect real records until hosting/data-location and billing are approved.

## Partner activation after admin approval

The admin approval endpoint now issues a one-time invitation as part of the approval transaction. It expires after 72 hours; only its keyed hash is stored. The approval response returns the invite URL to the authenticated admin once, for manual delivery to the applicant. The token is placed in the URL fragment, not the query string.

`POST /partner-activation` validates the invitation and password, then activates the partner account inside a transaction: user + partner + invitation consumption + audit. Passwords are scrypt hashes. The partner then signs in through `/auth/login`.

The `partner.html` page now contains the activation form and reads the invitation token from the fragment. It requires `window.PLASTER_API_BASE` to be configured; until the API is deployed and configured, activation intentionally shows a disconnected-server message. Email/SMS delivery and production account login UI are not yet connected. The backend login route exists, but the partner page still has a prototype login panel.

## Runtime wiring (new)

`functions/api/runtime.js` now exports a Node.js serverless `handler` and a testable `createRuntime({ pool, env })`. It wires the PostgreSQL repository, persistent user/session stores, password authentication, encryption/HMAC security and a database-backed fixed-window rate limiter. The rate limiter stores only keyed hashes of IP/path values; raw IP addresses are not written to the database.

The runtime requires these secret environment variables: `DATABASE_URL`, `PGSSL_CA` (trusted CA certificate), `PII_ENCRYPTION_KEY` and `PII_LOOKUP_HMAC_KEY`. Missing configuration fails closed. The PostgreSQL schema now includes `api_rate_limits`; apply the schema only after the production host, region, database role and billing are approved.

The admin and partner pages call the API but are not live until `window.PLASTER_API_BASE` is set and a production API is deployed. Do not enter real personal data before data-location, privacy, retention and security requirements are approved. The runtime wiring does not itself provision a database, create the first administrator, or deploy cloud resources.
