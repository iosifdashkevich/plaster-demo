# OBEKTIKA document management

## Current implementation boundary

The document registry migration and role policy are a private foundation. This release candidate exposes metadata-only list endpoints for administrator, partner and company cabinets. A provider-neutral S3-compatible adapter contract and unit tests now exist, including a disabled-by-default adapter, private quarantine keys, short-lived presigned targets, size/MIME limits, object inspection, approval-gated quarantine-to-private promotion, download URL generation and privileged deletion. Promotion verifies destination size, detected MIME metadata and the provider SHA-256 checksum when available before deleting the quarantine source. A separate fail-closed scanner boundary validates scanner outcomes, detected MIME and a trusted SHA-256 digest. Neither adapter is wired to API routes and no provider SDK, bucket, credentials or actual malware-scanning provider is configured. It still does not accept binary uploads or expose file contents. The migration is unapplied; do not send real personal data or production files to this branch.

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
2. `uploaded` / `quarantined`: upload is present but not available to users. A trusted server-side inspection/scanner computes and stores the SHA-256 exactly once; a browser-supplied digest is never authoritative.
3. `scan_status=clean`: a configured malware/content scanner has explicitly cleared the version.
4. `review_status=approved`: an administrator approved that exact clean version.
5. `upload_status=available`: only then may the API issue a short-lived, authenticated download/view grant.

Rejected or failed versions remain in the audit history and are not served. The scanner boundary is implemented as an injectable contract only; it does not inspect bytes by itself. A missing or unconfigured scanner must fail closed.

## Metadata endpoints now implemented

- `GET /admin/documents?reviewStatus=pending_review|approved|rejected&limit=&offset=`: administrator-only registry listing and review queue.
- `GET /partner/documents?limit=&offset=`: active partner session; query is scoped to the authenticated partner and returns only partner-shared lead documents.
- `GET /company/documents?limit=&offset=`: active company session. A pending representative sees only that company's registration/authority documents. After representative verification, the company also sees its own OBEKTIKA agency agreement and documents for leads assigned to that company.
- Responses contain document identity, category/audience, title, creator/time and latest-version display metadata/status. The repository applies tenant-scoped SQL first; the API then applies `canReadDocument` as a second authorization layer. Partner/company responses strip internal tenant IDs. Responses deliberately omit storage keys, SHA-256 hashes, encrypted review notes, provider details and signed URLs.
- `POST /documents/upload-intents` defines the authenticated upload-intent boundary. It accepts metadata only, derives partner/company ownership from the session, applies `canCreateDocument`, and writes the document, first pending version and audit events in one PostgreSQL transaction. Lead ownership/assignment is rechecked under a row lock; company verification is rechecked under a company row lock using the same lock order as lead assignment. Caller-supplied tenant IDs are ignored. The response returns only a short-lived upload URL, required headers, expiry and opaque document/version IDs — never the storage key.
- Upload intents require both an enabled private storage adapter and an enabled scanner. The runtime currently injects disabled adapters for both, so the endpoint deliberately returns `DOCUMENT_STORAGE_NOT_CONFIGURED` and does not create database rows. No production upload is enabled.
- The API still does not accept file bytes, complete uploads, run scanning, approve versions or serve/download files. The registry schema permits a pending upload intent without a pre-known digest and permits the trusted digest to be written once after server-side inspection. Missing storage or scanner configuration fails closed; there is no local/public fallback.


## Cabinet UI integration

- Partner cabinet renders only the authenticated partner's metadata list from `GET /partner/documents`.
- Company cabinet renders its own registration/authority files while representative verification is pending; the API exposes assigned-deal documents and the platform agreement only after verification.
- Administrator cabinet has a dedicated Documents tab with a review-status filter and tenant/deal identifiers for administrative triage.
- All three views show latest version, filename, category, size, upload/scan/review states and date. They do not expose object keys, checksums, storage URLs or private repository fields.
- Missing document-registry migration has a dedicated explanatory empty/error state. The views do not offer upload, download, preview or approval controls because the storage provider and scanner are not enabled.

## Remaining API/storage sequence

1. Authenticated caller requests an upload intent. The API validates category, lead ownership/assignment, audience, file limits and current account status. **Implemented, but disabled in runtime until storage and scanner are configured.**
2. API creates the logical document/version and a random private object key server-side. The object key is never client-selected. **Transactional repository implementation added.**
3. Configured storage adapter issues a short-lived upload URL for that exact key and required headers. If no approved adapter exists, return `DOCUMENT_STORAGE_NOT_CONFIGURED` without creating a public fallback. **Adapter contract exists; provider remains unconfigured.**
4. Client uploads directly to private object storage.
5. API verifies the quarantine object with provider-side HEAD and expected size. A trusted scanner reads the object, validates its actual file signature/content type, computes SHA-256 and reports a definitive clean/infected result. Provider HEAD metadata or a browser-supplied checksum alone is not proof of file content.
6. Only a clean scan can proceed to administrator review. The administrator approves/rejects the exact version with a timestamp and audit event.
7. After approval, the storage adapter copies the object from `quarantine/{documentId}/{versionId}` to its predetermined private `documents/{documentId}/{versionId}` key, verifies destination size/type and checksum metadata (when supplied by the provider), and only then deletes the quarantine source. If copy verification or cleanup fails, the version is not marked available; retries must be idempotent and no download is issued.
8. Download requests repeat role/tenant checks and issue a short-lived signed URL only for an available version. Record the grant in the audit trail.

## Data protection and rollout blockers

Before storage provisioning or real document processing, explicitly approve:
- a Russian-data-localized storage region and contractual data-processing terms;
- provider pricing, egress/request charges, billing limits and account ownership;
- private bucket/container policy, encryption and key management;
- tested backup, restore and retention/deletion procedures;
- malware scanning and incident response;
- maximum file sizes, allowed MIME types/extensions and retention periods.

The PostgreSQL migration is additive and has not been applied to any database. Do not merge or deploy this draft without explicit approval and a verified backup/restore plan.
