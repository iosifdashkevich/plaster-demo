# OBEKTIKA file storage provider decision

Status: Selectel S3 is the primary document-storage provider for the current release candidate. The backend adapter is pinned to the Selectel Moscow pool endpoint `https://s3.ru-6.storage.selcloud.ru` and signing region `ru-6`. The previous Yandex S3 adapter remains in the repository as a legacy alternative; it is not the selected runtime provider.

## Decision

Use **Selectel S3-compatible Object Storage, ru-6**, for the OBEKTIKA document workflow.

- Endpoint: `https://s3.ru-6.storage.selcloud.ru`
- Region/signing region: `ru-6`
- Runtime selector: `DOCUMENT_STORAGE_PROVIDER=selectel_s3`
- Bucket and access credentials are backend-only configuration.
- The adapter rejects endpoints and regions other than the pinned values until a deliberate, tested change is approved. It uses Virtual-Hosted addressing (`forcePathStyle: false`): the actual bucket must have vHosted addressing enabled because Selectel does not support CORS with Path-Style addressing. Verify the bucket's addressing mode in the Selectel control panel before synthetic browser-upload tests. A Path-Style bucket can be switched to vHosted, but a vHosted bucket cannot be switched back to Path-Style.

The code configuration is not proof that a bucket, credentials, policy, CORS configuration or production runtime is configured. Those must be verified independently in the Selectel account and backend secret manager.

## Security and release gates

Do not upload real client documents until all of the following are verified:

1. Russian personal-data localization is confirmed for the database, backend, initial collection path and object storage; a Russian object-storage pool alone does not establish system-wide compliance.
2. The exact Selectel account, project, ru-6 pool and bucket ownership are confirmed.
3. Billing, quotas, budget alerts and operational spending limits are agreed.
4. The bucket is private; public access and anonymous listing are disabled.
5. The backend access key has only the required bucket-scoped permissions. Credentials are stored only in backend secrets, never in Git, frontend code or chat.
6. Apply and verify the conditional-write bucket policy for `quarantine/*`: deny `s3:PutObject` when `s3:if-none-match` is absent. The upload adapter signs quarantine PUT requests with `If-None-Match: *`; the bucket policy must enforce the condition.
7. Apply `backend/selectel-s3-cors.json` only after checking the exact deployed frontend origins. Keep origins and allowed headers narrowly scoped.
8. Database backup and restore are configured and tested independently of object storage.
9. Synthetic upload, completion, automatic publication, private download, access revocation, expiry and cleanup tests pass against the actual bucket.
10. Bucket versioning is confirmed disabled before enabling the quarantine cleanup worker. Set `DOCUMENT_STORAGE_VERSIONING_MODE=disabled` only after checking the actual bucket state. Ordinary DeleteObject is not proof of permanent erasure on a versioned bucket.
11. Retention, deletion, audit, incident response and restore procedures are documented and approved.

## OBEKTIKA document lifecycle

The PostgreSQL document registry remains the source of truth for ownership, audience, status, version history and audit.

The provider-neutral adapter owns object transfer mechanics; authorization remains in the OBEKTIKA API and document-access policy.

- Uploads use short-lived signed PUT URLs and opaque generated keys under the private `quarantine/` prefix.
- The API validates the object, actual size, file signature/MIME and SHA-256 digest.
- The scanner is not configured in the current runtime. The state `not_scanned` must remain explicit and must never be represented as `clean`.
- With the configured no-scanner policy, eligible synthetic documents are automatically published after integrity checks and the applicable document-policy decision; no mandatory manual approval step should be introduced as a substitute for the agreed automatic workflow.
- Publication copies the verified object to the private `documents/` prefix and independently verifies the destination bytes before the database marks the version available.
- Downloads use short-lived signed GET URLs only after the API rechecks role, tenant ownership, current availability and access-block state.
- Quarantine cleanup is privileged, audited and lock-coordinated. It remains disabled until the bucket versioning state and deletion policy are verified.

The adapter's support for `not_scanned` is a workflow state, not a malware-safety verdict. Until a private scanner is deployed and tested, only synthetic documents should be used for end-to-end testing.

## Current implementation

- `functions/api/selectel-s3-storage.js` — Selectel S3 client, fixed endpoint and region, backend credentials and provider selection.
- `functions/api/storage-adapter.js` — provider-neutral quarantine, upload validation, digest verification, automatic publication and private download mechanics.
- `functions/api/document-access-policy.js` — role/tenant access checks.
- `functions/api/clamav-scanner.js` — optional ClamAV adapter; not enabled without a private reachable scanner.
- `selectel-s3-cors.json` — restricted browser upload CORS template.

The legacy `functions/api/yandex-s3-storage.js` adapter is retained for compatibility/history. Do not configure it alongside the selected Selectel provider.

## Current operational status

The repository contains the Selectel adapter and its automated tests. This does **not** establish that the real bucket is configured or reachable.

Still to verify in the authenticated cloud/backend environments:

- bucket name and ownership;
- access-key ID and secret in backend-only secrets;
- private/anonymous access settings;
- quarantine conditional-write Deny policy;
- exact CORS origins;
- bucket versioning state;
- actual synthetic upload, automatic publication and private download;
- runtime health with Selectel enabled.

No production migration, production deployment or real-client document upload is authorized by this decision record.

## Related files

- `functions/api/selectel-s3-storage.js`
- `functions/api/storage-adapter.js`
- `functions/api/selectel-s3-storage.test.js`
- `selectel-s3-cors.json`
- `document-management.md`
- `README.md`
