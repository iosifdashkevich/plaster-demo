# Selectel S3 — synthetic acceptance runbook

Status: **prepared, not executed**. This runbook is for a controlled integration window after the owner has authorized the Selectel account session and approved the exact test bucket. It does not authorize production configuration changes, real-document uploads, cleanup, or release deployment.

## Safety boundary

- Use a dedicated private test bucket in the verified `ru-6` pool. Do not use a bucket containing client, partner, employee, or other personal data.
- Use only synthetic PDF/PNG fixtures with no real names, addresses, phone numbers, emails, signatures, passport data, or contract contents.
- Keep credentials in the backend host's secret manager. Never place access keys in Git, browser JavaScript, chat, screenshots, or test output.
- Do not change bucket policy, CORS, versioning, lifecycle, retention, encryption, or host secrets during a read-only inspection. Any required change must be separately reviewed and approved.
- Do not set `DOCUMENT_STORAGE_VERSIONING_MODE=disabled` until the bucket's actual versioning state has been read and independently confirmed. Do not enable the quarantine cleanup worker during initial acceptance.
- The adapter does not send SSE headers. Selectel S3 bucket-side encryption configuration is not exposed by this integration. Before real documents are permitted, obtain authoritative confirmation of at-rest encryption for the selected pool/account and record the evidence; if that is insufficient, stop and approve a separate client-side encryption design.
- The adapter's unit tests use an injected fake SDK. A passing CI run is not proof of connectivity to the real Selectel service.

## Preconditions — inspect only

Record evidence for each item before any write test:

1. Correct Selectel account and project are authenticated.
2. Dedicated bucket name and exact pool are confirmed; endpoint is `https://s3.ru-6.storage.selcloud.ru`, signing region is `ru-6`.
3. Bucket addressing is **Virtual-Hosted (vHosted)**. The adapter intentionally sets `forcePathStyle: false`; Selectel does not support CORS for Path-Style buckets. If the bucket is currently Path-Style, enable vHosted in the Selectel control panel before browser-upload acceptance. Selectel allows Path-Style → vHosted, but not vHosted → Path-Style. Record the observed setting; do not infer it from the adapter.
4. Bucket is private; public access is not enabled.
5. Dedicated S3 key is scoped to the test bucket and has only the operations required for the test.
6. CORS allows only the exact deployed OBEKTIKA origins and the required `PUT` method and `Content-Type` / `If-None-Match` headers. No wildcard origin.
7. Bucket policy includes the reviewed `DenyQuarantinePutWithoutIfNoneMatch` statement for `quarantine/*`; it does not accidentally block the backend's server-side copy into `documents/*`.
8. Actual versioning and retention/lifecycle behavior are recorded. No assumption is made from environment variables or repository configuration.
9. At-rest encryption behavior and data-location evidence are recorded and approved before real personal data use.
10. Backend secrets are configured only in the host secret manager:
   - `DOCUMENT_STORAGE_PROVIDER=selectel_s3`
   - `DOCUMENT_STORAGE_BUCKET`
   - `DOCUMENT_STORAGE_ACCESS_KEY_ID`
   - `DOCUMENT_STORAGE_SECRET_ACCESS_KEY`
   - optional endpoint/region values, if set, exactly match the pinned values.
11. Production database and real-user workflows are not used for this test. Use a disposable test environment with the release schema and synthetic accounts.

If any precondition is unknown or fails, stop. Do not attempt to compensate by broadening permissions or disabling safeguards.

## Synthetic test sequence

Use a fresh synthetic document ID and version ID for every run. Capture HTTP status, sanitized request ID, object key prefix, content length, and expected/actual result; never capture credentials or signed URL query strings.

| Test | Action | Expected result |
|---|---|---|
| S1 — provider selection | Start the test runtime with the explicit Selectel provider and valid test-only credentials | Runtime selects Selectel; endpoint and region remain pinned to `ru-6`. |
| S2 — upload intent | Request an authorized upload URL for a synthetic PDF within the 15 MiB limit | HTTPS presigned URL targets only `quarantine/{documentId}/{versionId}`; required headers include exact content type and `If-None-Match: *`. |
| S3 — CORS preflight | From an allowed test origin, preflight the upload using only the required method/headers | Browser preflight succeeds for the exact allowed origin; an unlisted origin is not granted access. |
| S4 — first conditional PUT | Upload the synthetic fixture with the exact signed headers | First write succeeds. |
| S5 — overwrite resistance | Repeat a PUT to the same quarantine key using the same conditional requirement | Existing object is not overwritten; expected response is `412 Precondition Failed` (or provider-documented equivalent, recorded for review). |
| S6 — content validation | Finalize/inspect the upload through the API | Size, MIME signature, content type and SHA-256 are checked against actual bytes; altered or mismatched content is rejected. |
| S7 — private publication | Approve the synthetic document through the normal authorized workflow | Server-side copy creates the matching `documents/{documentId}/{versionId}` object; destination is re-read and its size/type/digest verified. Quarantine source remains until the database marks the version available. |
| S8 — scanner state | Run with scanner deliberately absent in the test environment | State remains `not_scanned`, never `clean`; eligible private publication follows the configured release policy. |
| S9 — role isolation | Request document metadata/download as the owning partner, assigned company, unrelated partner/company, and administrator | Only the owning partner and assigned company receive their permitted records; unrelated tenants are denied; administrator access follows the explicit admin policy. |
| S10 — signed download | Request a download URL for an approved, available synthetic version | HTTPS URL is short-lived (60 seconds) and addresses only the exact private `documents/` object. Pending, blocked, unapproved or unavailable versions are denied. |
| S11 — quarantine cleanup gate | Attempt the adapter cleanup operation while versioning is unset or enabled | Operation fails closed with `DOCUMENT_CLEANUP_BUCKET_VERSIONING_NOT_CONFIRMED_DISABLED`; no DeleteObject request is sent. |
| S12 — failure recovery | Simulate a database commit failure after successful private copy, then retry publication | Existing destination is accepted only after exact size/type/digest verification; quarantine source remains available until the database commit succeeds. |

## Exit criteria

Acceptance is complete only when all applicable tests pass, evidence is recorded, and the owner signs off on:
- private bucket and least-privilege key policy;
- exact CORS and conditional-write policy;
- successful conditional upload, immutable publication and digest verification;
- private signed download and cross-tenant denial;
- versioning/retention and cleanup behavior;
- at-rest encryption and data-location evidence;
- backup/restore and incident-response readiness.

A failed or ambiguous result is a blocker, not a warning to bypass. Do not use real documents until all release blockers, including Russian personal-data localization and legal/operational review, are separately cleared.

## Current repository evidence

- `selectel-s3-storage.test.js` covers provider pinning, fail-closed configuration, conditional upload signing, cleanup gating and 60-second private download signing with a fake SDK.
- `storage-adapter.js` owns quarantine validation, SHA-256 verification, private publication and download release checks.
- GitHub Actions CI validates the code against its test environment; it does not contact the owner's Selectel bucket.
