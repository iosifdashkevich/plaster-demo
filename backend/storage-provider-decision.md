# OBEKTIKA file storage provider decision

Status: Yandex Cloud Object Storage provisioning has started for the controlled pilot. As of 2026-12-11, the private bucket `obektika-documents-2026`, service account `obektika-storage`, and a static access key have been created. The bucket region `ru-central1` still requires console-side confirmation. The secret key must never be committed to GitHub, pasted into chat, or exposed to browser code.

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
9. New uploads enter quarantine. They must not be visible/downloadable by partners or companies until malware scanning is completed successfully and admin review is approved. A scanner/provider has not yet been selected; therefore upload activation remains blocked.
10. Retention, deletion, audit, incident response and restore procedures are documented and tested.

## OBEKTIKA integration design

Keep the existing `documents` and `document_versions` registry as the source of truth for ownership, audience, status, version history and review.

Add a provider-neutral storage adapter behind the backend API:
- `createUploadIntent` — authorize actor, create pending document/version metadata, mint a short-lived signed upload URL to a quarantine prefix.
- `completeUpload` — verify object existence, actual byte size and checksum; mark uploaded/quarantined.
- `scanDocument` — run malware/content inspection; record clean/rejected result and audit event.
- `createDownloadIntent` — re-check current document policy and tenant ownership, require clean scan plus approved review, then mint a short-lived signed GET URL.
- `deleteObject` — privileged, audited retention/deletion workflow only.

The provider adapter must not decide authorization. The existing OBEKTIKA policy remains authoritative. Never return storage keys, SHA-256 values, encrypted review notes, bucket names or permanent object URLs in cabinet DTOs.

## Rollout sequence

1. Confirm Russian hosting/localization and backup/restore gates.
2. Create a private test bucket using synthetic files only.
3. Implement and test the S3 adapter with upload/download disabled by default.
4. Select and integrate malware scanning; verify quarantine and rejection flows.
5. Add API tests for cross-tenant access, expired URLs, oversized files, MIME spoofing, checksum mismatch, rejected scans, pending review and revoked access.
6. Only then enable uploads in a controlled pilot.

## Alternatives reviewed

- **Selectel S3:** strong alternative. Its documentation says S3 is 152-FZ aligned by default and supports Russian pools; published trial offer is 30 days, then pay-as-you-go. Re-evaluate if Yandex account/billing/region is unsuitable.
- **Cloudflare R2:** attractive free quota (10 GB) and free egress, but supported data jurisdictions listed by Cloudflare do not include Russia; not selected for client personal documents.
- **Supabase Storage:** 1 GB on Free, but current published project regions do not include Russia; not selected for client personal documents.

## Current status

Pilot infrastructure status (2026-12-11): private bucket `obektika-documents-2026` (1 GB) created; service account `obektika-storage` created; static access key generated. Confirm the bucket's actual region in the Yandex Cloud console before enabling backend access. The access key has not been placed in this repository and must be stored only in the backend secret manager/environment. Next infrastructure steps: confirm region and account ownership/billing; restrict the service account to the exact bucket and minimum required S3 actions; add the bucket name, access-key ID and secret key as backend-only secrets; verify the private-bucket policy and short-lived signed URLs. The Yandex adapter is present in code, but runtime storage and scanner remain disabled until configuration is complete.

ClamAV integration boundary: a real ClamAV INSTREAM adapter and runtime wiring are present in code, but no reachable private `clamd` service is configured. Set `DOCUMENT_SCANNER_PROVIDER=clamav` only after deploying a private scanner endpoint and configuring `CLAMAV_HOST`/optional `CLAMAV_PORT`; never expose clamd publicly. Upload completion, publication and downloads must remain fail-closed until both storage and scanner are operational and end-to-end tests pass.

No database migration has been applied. Do not send real personal data or production documents to this branch.
