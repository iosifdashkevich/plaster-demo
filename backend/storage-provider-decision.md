# OBEKTIKA file storage provider decision

Status: Yandex Cloud Object Storage provisioning is underway for the controlled pilot. As of 2026-12-11, the private bucket `obektika-documents-2026`, service account `obektika-storage`, and a static access key have been created. The user confirmed that the bucket region is `ru-central1`. The user also confirmed that `obektika-storage` has the `storage.editor` role scoped directly to this bucket (not the folder/cloud). This records the user's console confirmation; billing controls, private-access policy, backend secret configuration, database localization and backup/restore gates remain separate checks. The secret key must never be committed to GitHub, pasted into chat, or exposed to browser code.

## Decision

Use **Yandex Cloud Object Storage (S3 API), Standard class, private bucket**, as the preferred first provider for a limited pilot, subject to account ownership, billing controls, Russian-region confirmation, and legal/security review.

Official product page: https://yandex.cloud/ru/services/storage

The currently published free-tier allowance is the first 1 GB of Standard storage and 100,000 operations per month. This is a useful development/pilot allowance, not a production capacity commitment. Usage beyond the free allowance is billable; outbound traffic, requests, storage class and other Cloud resources must be checked in the live billing calculator before enabling uploads.

## Why this option

- S3-compatible API, allowing the backend to use a provider-neutral storage adapter.
- Private bucket and IAM/policy-based access; browser clients must never receive bucket credentials.
- Russian cloud infrastructure is a better starting point for the Russian personal-data localization constraint than providers whose listed storage jurisdictions do not include Russia.
- The free monthly allowance is enough to validate the upload workflow with synthetic/non-personal test files.

Yandex Cloud's general statement about security/152-FZ is not a legal conclusion that the whole OBEKTIKA information system is compliant. The operator remains responsible for lawful processing, access controls, retention, threat model, security measures and processor terms.

## Important deployment gate

Do not upload real client documents until ALL of the following are confirmed:

1. The primary personal-data database and the application/backend that first receive personal data are hosted in the Russian Federation, with a documented data-flow and provider/subprocessor review. A Russian S3 bucket alone does not satisfy localization if the database or initial collection path is outside Russia.
2. The exact Object Storage bucket location/region is confirmed in the Yandex Cloud console and recorded in deployment configuration.
3. Account owner, billing method, quotas, budget alerts and hard operational limits are agreed.
4. Database backups and restore are configured and tested independently. Object storage is not a substitute for PostgreSQL backup.
5. The bucket is private: public access and anonymous listing disabled; no public object URLs.
6. Server-side IAM service account has only the required bucket permissions. Secrets stay in the backend secret manager/environment, never in Git, frontend JS, HTML or browser storage.
7. Signed upload/download URLs are short-lived and minted only after role/tenant authorization. Never expose storage keys, object keys, credentials or permanent URLs to clients.
8. Upload validation enforces size limits, extension allowlist, MIME sniffing, filename normalization and cryptographic checksum. Files are stored under opaque generated keys, not user-provided paths.
9. New uploads enter a private quarantine prefix. Antivirus is deliberately deferred for the current pilot. When no scanner is configured, the API records `scan_status=not_scanned` (never `clean`), verifies actual file signature/MIME, byte count and SHA-256, then automatically releases the exact verified object to the private documents prefix. This does not detect all malware; keep the bucket private, limit formats/size, display the unscanned state, and use synthetic files until the separate localization, backup, IAM and incident-response gates are approved.
10. Retention, deletion, audit, incident response and restore procedures are documented and tested.
11. Before any quarantine deletion, verify in the Yandex console that bucket versioning is disabled and set the backend-only environment variable `DOCUMENT_STORAGE_VERSIONING_MODE=disabled`. The Yandex adapter rejects DeleteObject calls from all code paths when the setting is missing, enabled or unknown. If versioning is enabled, do not set this flag; a version-aware permanent-deletion workflow and retention/evidence policy are required first.

## OBEKTIKA integration design

Keep the existing `documents` and `document_versions` registry as the source of truth for ownership, audience, status, version history and review.

Add a provider-neutral storage adapter behind the backend API:
- `createUploadIntent` — authorize actor, create pending document/version metadata, mint a short-lived signed upload URL to a quarantine prefix.
- `completeUpload` — verify object existence, actual byte size, file signature/MIME and SHA-256 from the stored bytes; record `clean`, `rejected`, or explicit `not_scanned` evidence.
- `scanDocument` — optional future malware inspection. If enabled, only a definitive clean result is eligible for automatic release; infected/indeterminate results remain unavailable. With scanning disabled, the immutable `not_scanned` state is preserved.
- `promoteDocument` — automatically copy and independently verify eligible bytes in the private documents prefix; commit `available` only after destination verification.
- `createDownloadIntent` — re-check current availability, access-block state, role and tenant ownership, then mint a short-lived signed GET URL. An antivirus verdict is not fabricated when scanning is disabled.
- `deleteObject` — privileged, audited retention/deletion workflow only.

The provider adapter must not decide authorization. The existing OBEKTIKA policy remains authoritative. Never return storage keys, SHA-256 values, encrypted review notes, bucket names or permanent object URLs in cabinet DTOs.

## Rollout sequence

1. Confirm Russian hosting/localization and backup/restore gates.
2. Create a private test bucket using synthetic files only.
3. Implement and test the S3 adapter with upload/download disabled by default.
4. Keep antivirus disabled for the agreed initial pilot; test explicit `not_scanned` handling, automatic private release, access blocking and incident response using synthetic files. Treat optional scanner integration as a later hardening project, not a launch prerequisite.
5. Add API tests for cross-tenant access, expired URLs, oversized files, MIME/signature spoofing, checksum mismatch, rejected/indeterminate scanner results, automatic release retries and revoked access.
6. Enable uploads only after Russian data-localization, bucket/IAM, conditional-write policy, backup/restore, retention and synthetic end-to-end checks are approved.

## Alternatives reviewed

- **Selectel S3:** strong alternative. Its documentation says S3 is 152-FZ aligned by default and supports Russian pools; published trial offer is 30 days, then pay-as-you-go. Re-evaluate if Yandex account/billing/region is unsuitable.
- **Cloudflare R2:** attractive free quota (10 GB) and free egress, but supported data jurisdictions listed by Cloudflare do not include Russia; not selected for client personal documents.
- **Supabase Storage:** 1 GB on Free, but current published project regions do not include Russia; not selected for client personal documents.

## Current status

Pilot infrastructure status (2026-12-11): private bucket `obektika-documents-2026` (1 GB) created; service account `obektika-storage` created; static access key generated. The user confirmed bucket region `ru-central1` and bucket-scoped `storage.editor` for `obektika-storage`. These are user-reported console confirmations, not an independent cloud API inspection. The access key has not been placed in this repository and must be stored only in the backend secret manager/environment. Remaining steps: confirm account ownership/billing and budget limits; verify public access and anonymous listing are disabled; apply and test the conditional-write Deny policy for `quarantine/*`; add bucket name, access-key ID and secret key as backend-only secrets; then run synthetic upload/publication/download tests. The Yandex adapter is present in code, but runtime storage and scanner remain disabled until configuration is complete.

Optional ClamAV integration boundary: a real ClamAV INSTREAM adapter and runtime wiring are present in code, but no reachable private `clamd` service is configured. Antivirus is intentionally not a prerequisite for the current pilot. Leave `DOCUMENT_SCANNER_PROVIDER` unset. If scanning is added later, deploy a private scanner endpoint and configure `CLAMAV_HOST`/optional `CLAMAV_PORT`; never expose clamd publicly. Upload completion, automatic publication and downloads remain fail-closed when storage or required integrity checks fail.

No database migration has been applied. Do not send real personal data or production documents to this branch.
