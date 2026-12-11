# OBEKTIKA document management

## Current implementation boundary

The document registry migration and role policy are a private foundation. This release candidate exposes metadata-only list endpoints for administrator, partner and company cabinets. A provider-neutral S3-compatible adapter contract and unit tests now exist, including a disabled-by-default adapter, private quarantine keys, short-lived presigned targets, size/MIME limits, object inspection, approval-gated quarantine-to-private promotion, download URL generation and privileged deletion. The admin publication endpoint now copies the approved version to its deterministic private destination, commits the published key and `available` state with an immutable audit event, and only then attempts quarantine cleanup. Promotion verifies destination size, detected MIME metadata and the provider SHA-256 checksum when available, but deliberately retains the quarantine source until the database publication transaction commits. A separate fail-closed scanner boundary validates scanner outcomes, detected MIME and a trusted SHA-256 digest. The handler now receives both adapters through dependency injection and implements the upload-intent and upload-completion API boundaries. The production runtime deliberately injects disabled storage and scanner adapters: no provider SDK, bucket, credentials or malware-scanning service is configured, so neither route can issue an upload URL or finalize a file in production. The API itself never receives binary bytes; an enabled client would upload directly to private quarantine storage. The migration is unapplied; do not send real personal data or production files to this branch.

## Document categories

- `partner_source_material`: photos, scope notes and initial customer/object information supplied by the referring partner.
- `company_estimate`: the construction company's estimate for the approved scope.
- `customer_company_contract`: the customer–construction company works contract.
- `platform_company_contract`: the OBEKTIKA–construction company agency agreement.
- `partner_company_contract`: the partner–construction company agreement.
- `customer_payment_confirmation`: supporting evidence for customer payments; the evidence is not itself a verified receipt.
- `acceptance_act`: work completion and acceptance evidence.
- `company_registration`: company registration and legal profile evidence.
- `representative_authority`: representative identity/authority and power-of-attorney evidence.

## Access model

- Administrators can review every document.
- Partners can submit source material only for their own lead and can read only documents explicitly shared with their partner scope.
- A company representative whose verification is pending may submit and read only their own company's registration/authority documents. They cannot access lead documents.
- A verified, active company can submit deal documents only for leads assigned to that company and can read only its own explicitly shared documents. Its own OBEKTIKA agency agreement (`platform_company_contract`) is visible after representative verification even though it is not attached to a lead.
- Client/customer documents must not be exposed to unrelated partners or companies. The authenticated API must tenant-scope the database query before applying the document access predicate.
- The internal storage key, provider credentials, signed URLs and raw private metadata must never be returned as ordinary document metadata.

## Version and review lifecycle

Each logical document has immutable numbered versions. Replacing a file creates a new version; it never overwrites an earlier binary. Review applies to an exact version and does not carry forward to a replacement.

Expected lifecycle:

1. `pending_upload`: server has created a private upload intent; binary is not yet trusted. The SHA-256 is intentionally null at this stage because the server has not inspected the uploaded bytes.
2. `quarantined`: upload is present but not available to users. `POST /documents/{documentId}/versions/{versionId}/complete-upload` checks provider-side object length, then calls the injected scanner against the private quarantine object. Only scanner-produced SHA-256 and a definitive scan outcome are persisted; a browser-supplied digest is never accepted. An infected result remains quarantined with `scan_status=rejected`.
3. `scan_status=clean`: a configured malware/content scanner has explicitly cleared the version.
4. `review_status=approved`: an administrator approved that exact clean version.
5. `upload_status=available`: only then may the API issue a short-lived, authenticated download/view grant.

Rejected or failed versions remain in the audit history and are not served. The scanner boundary is an injectable contract; the adapter validates the result shape but the provider implementation must stream and inspect the actual object bytes, verify file signatures, calculate SHA-256 over the full stream and run malware detection. A missing, unavailable or indeterminate scanner must fail closed and must not finalize the upload.

## Metadata endpoints now implemented

- `GET /admin/documents?reviewStatus=pending_review|approved|rejected&limit=&offset=`: administrator-only registry listing and review queue.
- `POST /admin/documents/{documentId}/versions/{versionId}/review`: administrator-only decision for the exact version. Only a quarantined version with a clean scan can be approved or rejected; the operation locks the version, stores the review note encrypted, and appends an immutable audit event. Repeated decisions conflict. This endpoint does not publish the file or make it downloadable.
- `GET /partner/documents?limit=&offset=`: active partner session; query is scoped to the authenticated partner and returns only partner-shared lead documents.
- `GET /company/documents?limit=&offset=`: active company session. A pending representative sees only that company's registration/authority documents. After representative verification, the company also sees its own OBEKTIKA agency agreement and documents for leads assigned to that company.
- Responses contain document identity, category/audience, title, creator/time and latest-version display metadata/status. The repository applies tenant-scoped SQL first; the API then applies `canReadDocument` as a second authorization layer. Partner/company responses strip internal tenant IDs. Responses deliberately omit storage keys, SHA-256 hashes, encrypted review notes, provider details and signed URLs.
- `POST /documents/upload-intents` accepts metadata only, derives tenant ownership from the authenticated session, applies `canCreateDocument`, and writes the document, first pending version and audit events in one PostgreSQL transaction. Lead ownership/assignment and company verification are rechecked under database locks. Caller-supplied tenant IDs are ignored. The response contains only a short-lived upload URL, required headers, expiry and opaque IDs — never the storage key.
- `POST /documents/{documentId}/versions/{versionId}/complete-upload` is scoped to the original uploader and tenant. It performs provider-side HEAD length verification, asks the scanner to inspect the private quarantine object, and finalizes only a valid clean/infected result. SHA-256, scan status and append-only audit events are written in one transaction. Duplicate finalization is rejected; scanner errors leave the upload pending for a controlled retry.
- The runtime injects disabled storage and scanner adapters. Therefore upload-intent and completion routes return safe errors until a private provider and real scanner are configured. No production upload is enabled; there is no local/public fallback.


## Cabinet UI integration

- Partner cabinet renders only the authenticated partner's metadata list from `GET /partner/documents`.
- Company cabinet renders its own registration/authority files while representative verification is pending; the API exposes assigned-deal documents and the platform agreement only after verification.
- Administrator cabinet has a dedicated Documents tab with a review-status filter and tenant/deal identifiers for administrative triage.
- All three views show latest version, filename, category, size, upload/scan/review states and date. They do not expose object keys, checksums, storage URLs or private repository fields.
- The administrator cabinet exposes approve/reject controls only for the exact version whose upload is quarantined and whose malware scan is clean. Rejection requires a reason; the optional review note is encrypted server-side. The decision is confirmed in the UI and the queue refreshes after the server response. Approval does not publish the file or grant download access. A separate publish control appears only for the exact version after clean scanning and approval; it calls the admin-only publication endpoint and reports deferred quarantine cleanup without misrepresenting the committed publication state. The runtime storage provider and scanner remain disabled, so the control safely returns a configuration error until approved infrastructure is connected. Partner, company and admin cabinets now show a download control only for an available exact version. The authenticated routes `/documents/{documentId}/versions/{versionId}/download` and `/admin/documents/{documentId}/versions/{versionId}/download` repeat tenant checks, require an available clean approved version, issue a 60-second HTTPS signed URL, and append `access.granted` before returning it. The repository rechecks ownership, company active/representative-verification state and publication state in the grant transaction. Object keys are never returned to the browser. The UI explains the storage-not-configured state; runtime downloads remain safely unavailable until the approved private provider is configured.
- Missing document-registry migration has a dedicated explanatory empty/error state.

## Remaining API/storage sequence

1. Authenticated caller requests an upload intent. The API validates category, lead ownership/assignment, audience, file limits and current account status. **Implemented, but disabled in runtime until storage and scanner are configured.**
2. API creates the logical document/version and a random private object key server-side. The object key is never client-selected. **Transactional repository implementation added.**
3. Configured storage adapter issues a short-lived upload URL for that exact key and required headers. If no approved adapter exists, return `DOCUMENT_STORAGE_NOT_CONFIGURED` without creating a public fallback. **Adapter contract exists; provider remains unconfigured.**
4. Client uploads directly to private object storage. The signed PUT is create-only (`If-None-Match: *`) so the same quarantine key cannot be overwritten after scanning or while the URL remains valid.
5. Client calls the authenticated completion endpoint. The API verifies the quarantine object with provider-side HEAD and expected size. A trusted scanner reads the object bytes, validates actual file signature/content type, computes SHA-256 and reports a definitive clean/infected result. Provider HEAD metadata or a browser-supplied checksum alone is not proof of file content. **Completion route and transactional finalization are implemented; production adapters remain disabled.**
6. Only a clean scan can proceed to administrator review. **Implemented:** `POST /admin/documents/{documentId}/versions/{versionId}/review` accepts an admin-only decision for the exact version, encrypts the optional review note, and records the decision and append-only audit event in one transaction. Rejected or infected versions are never eligible for publication.
7. After approval, `POST /admin/documents/{documentId}/versions/{versionId}/publish` copies the object from `quarantine/{documentId}/{versionId}` to its deterministic private `documents/{documentId}/{versionId}` key and verifies destination size/type and checksum metadata (when supplied by the provider). **The adapter does not delete the quarantine source.** PostgreSQL first commits `published_storage_key`, `upload_status=available` and the immutable `document.published` audit event in one transaction. Only after that commit does the API attempt quarantine cleanup. If the database commit fails, both copies remain private and a retry can safely finish publication; if cleanup fails after commit, the endpoint reports `cleanupPending=true` while the published document remains available. The operation is idempotent for already-published versions.
8. **Implemented:** download requests repeat role/tenant checks, require a published clean/approved exact version, issue a 60-second signed URL and record `access.granted` in the same authorization flow. The provider remains disabled in runtime, so the endpoint fails closed until infrastructure is configured.

## Data protection and rollout blockers

Before storage provisioning or real document processing, explicitly approve:
- a Russian-data-localized storage region and contractual data-processing terms;
- provider pricing, egress/request charges, billing limits and account ownership;
- private bucket/container policy, encryption and key management;
- tested backup, restore and retention/deletion procedures;
- malware scanning and incident response;
- maximum file sizes, allowed MIME types/extensions and retention periods.

The PostgreSQL migrations `20261211_document_registry_foundation.sql` and `20261218_document_publication_state.sql` are additive and have not been applied to any database. Do not merge or deploy this draft without explicit approval and a verified backup/restore plan.\n\n## Publication state migration\n\n`20261218_document_publication_state.sql` adds a unique `published_storage_key` separate from the immutable quarantine `storage_key`. PostgreSQL permits the key to be set only during the one-way transition from a clean, approved quarantined version to `available`; the key cannot later be changed. The `available` constraint requires this private destination key. The migration also extends the append-only audit action allowlist with `document.published`. Apply it only after the registry foundation migration and only under the previously documented infrastructure approval gates.\n