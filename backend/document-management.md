# OBEKTIKA document management

## Current implementation boundary

The document registry, tenant access policy, private S3-compatible storage adapter and upload lifecycle are implemented in the draft branch. The current workflow is designed for automatic processing: the authenticated user creates an upload intent, uploads directly to a private quarantine key, and completes the upload. The API verifies provider-side object size and MIME metadata, calculates SHA-256 from the stored bytes, and records the result. If antivirus is configured, its definitive clean/infected result is used. If antivirus is not configured or becomes unavailable during the request, the file is explicitly marked `not_scanned`; this is never represented as a clean scan.

Eligible files are automatically copied to their deterministic private `documents/{documentId}/{versionId}` key, marked available in PostgreSQL, and made downloadable only through authenticated role/tenant checks. There is no mandatory administrator review or publish step. An administrator can block access to an individual document in exceptional cases; the action is audited and can be reversed by an administrator. A block prevents partner/company access but preserves administrator access for investigation.

**Production remains fail-closed.** Runtime storage is still disabled until the private Selectel S3 bucket, least-privilege credentials, backend secrets and live storage checks are approved. No malware scanning service is configured. The migrations are unapplied; do not send real personal data or production files to this branch.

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

- Administrators can inspect all documents, including documents whose participant access has been blocked.
- Partners can submit source material only for their own lead and can read only documents explicitly shared with their partner scope.
- A company representative whose verification is pending may submit and read only their own company's registration/authority documents. They cannot access lead documents.
- A verified, active company can submit deal documents only for leads assigned to that company and can read only its own explicitly shared documents. Its own OBEKTIKA agency agreement (`platform_company_contract`) is visible after representative verification even though it is not attached to a lead.
- Company estimates, customer-company contracts, partner-company contracts and acceptance acts are shared with the partner and company assigned to that lead. Customer payment confirmations, company registration/authority files and the OBEKTIKA-company agreement remain company/admin-only. Client/customer documents must not be exposed to unrelated partners or companies. The authenticated API must tenant-scope the database query before applying the document access predicate.
- The internal storage key, provider credentials, signed URLs and raw private metadata must never be returned as ordinary document metadata.
- An administrator access block is checked both by the role policy and again inside the database transaction that records a download grant. The API cannot issue a participant download URL after a block.

## Automatic upload and release lifecycle

Each logical document has immutable numbered versions. Replacing a file creates a new version; it never overwrites an earlier binary.

1. `pending_upload`: the server creates a short-lived private upload intent. The browser does not choose the storage key and cannot supply a trusted digest.
2. The client uploads directly to the private quarantine key. Upload URLs are short-lived and create-only; the same key cannot be overwritten.
3. `POST /documents/{documentId}/versions/{versionId}/complete-upload` verifies provider-side object size and metadata and calculates SHA-256 from the stored bytes. Browser-supplied checksums are not trusted.
4. With an enabled scanner, a definitive clean result is recorded as `scan_status=clean`; an infected result is recorded as `rejected` and is never released. A scanner exception or explicit `status=error` falls back to the same integrity-only path as a disabled scanner: the server independently re-reads the quarantined object, verifies size, MIME and SHA-256, and records `scan_status=not_scanned`. Invalid or contradictory scan evidence is not treated as an outage and blocks finalization.
5. When no scanner is enabled or the scanner is unavailable, the server records `scan_status=not_scanned` and an immutable `scan.skipped` audit event. Format, size and digest checks are not a substitute for malware detection; the UI must continue to disclose that antivirus scanning was not performed.
6. Eligible versions are automatically marked as system-released; no administrator approval is required. The storage adapter copies the immutable quarantine object to the private document prefix and verifies the destination bytes before PostgreSQL commits `upload_status=available` and the `document.published` audit event.
7. Only after the database commit does the API attempt quarantine cleanup. If the copy or database commit fails, the operation can be retried safely. If cleanup fails after commit, the document remains available and the response reports `cleanupPending=true`.
8. Partner/company downloads require an available version, a live role/tenant match, an unblocked document and a fresh short-lived HTTPS URL. Downloads are forced as attachments. The API records `access.granted` after rechecking the access state in the database transaction.

The system does not expose public URLs. `not_scanned` is never renamed to `clean`. The user interface clearly states when antivirus scanning was not performed.

## Administrator access controls

- The Documents tab is a registry and exception-management view, not a mandatory review queue.
- It displays upload status, scan status, whether release was automatic, and the document's partner/company/lead scope.
- Administrators can block or restore participant access to an individual document. The optional reason is encrypted before persistence; the immutable audit log records `document.access_blocked` or `document.access_unblocked`.
- Administrators retain access to blocked files for investigation.
- The old review/publish API routes remain for compatibility with historical records during this draft transition, but the current cabinet no longer presents them as required workflow steps. New eligible uploads use automatic release.
- The completion endpoint attempts to delete the quarantine source after the published copy is committed. The selected Selectel S3 adapter blocks every DeleteObject call unless `DOCUMENT_STORAGE_VERSIONING_MODE=disabled` is explicitly configured, covering immediate cleanup, compatibility routes and the standalone cleanup job. If deletion or its database acknowledgement fails, the one-shot cleanup job can retry under the same per-version lock and records an audit event after success. The job is not scheduled or enabled in production. Before any cleanup run, an operator must verify that bucket versioning is disabled in the Selectel console. This guard exists because S3 DeleteObject on a versioned bucket may create only a delete marker rather than physically remove the prior object version.

## API endpoints

- `GET /admin/documents?limit=&offset=`: administrator-only document registry.
- `PATCH /admin/documents/{documentId}/access`: administrator-only access block/unblock; body contains a boolean `blocked` and optional note.
- `GET /partner/documents?limit=&offset=`: active partner session; only partner-shared lead documents.
- `GET /company/documents?limit=&offset=`: active company session. A pending representative sees only that company's registration/authority documents. After representative verification, the company also sees its own OBEKTIKA agency agreement and documents for leads assigned to that company.
- `POST /documents/upload-intents`: accepts metadata only, derives tenant ownership from the authenticated session, applies `canCreateDocument`, and writes the document, first pending version and audit events in one PostgreSQL transaction.
- `POST /documents/{documentId}/versions/{versionId}/complete-upload`: scoped to the original uploader and tenant; verifies the uploaded object, records trusted hash/scan evidence, automatically releases eligible versions, commits availability, and attempts quarantine cleanup. It is idempotent for a quarantined or already available version, allowing safe retry after transient storage/database errors.
- `GET /documents/{documentId}/versions/{versionId}/download`: role-scoped participant download; requires an available and unblocked version.
- `GET /admin/documents/{documentId}/versions/{versionId}/download`: administrator download for investigation, including blocked files.

Responses contain document identity, category/audience, title, creator/time and latest-version display metadata/status. They omit storage keys, SHA-256 hashes, encrypted notes, provider details and signed URLs except for the short-lived URL returned by an authorized download endpoint.

## Cabinet UI integration

- Partner and company cabinets display their own authorized document metadata and expose downloads only for available versions.
- The administrator cabinet displays the full registry and provides block/unblock controls. It no longer requires a review or publish action for each upload.
- All cabinets display the antivirus state. A `not_scanned` file is explicitly labelled as not scanned.
- The UI does not expose object keys, checksums, storage URLs or private repository fields.
- Access to participant files is checked server-side; hiding a button in the browser is not treated as authorization.

## Migration order and rollout blockers

The additive document migrations must be reviewed and applied in order only after backup/restore approval:

1. `20261211_document_registry_foundation.sql`
2. `20261218_document_publication_state.sql`
3. `20261218_document_upload_expiry.sql`
4. `20261220_document_manual_review_without_scanner.sql` — allows the explicit `not_scanned` state without treating it as clean.
5. `20261221_document_automatic_release_and_access_block.sql` — adds administrative access-block state and audit actions for automatic release/rejection.
6. `20261222_document_quarantine_cleanup_retry.sql` — tracks successful deletion of the original quarantine copy and enables retry bookkeeping; it does not alter the published document. The cleanup job remains unscheduled and must not run until bucket versioning is verified disabled.
7. `20261225_partner_source_document_assignment.sql` — links partner source documents uploaded before company assignment to the company later assigned to that lead. It changes only the tenant link for explicitly shared partner-source files, records an audit event, and preserves partner-only documents.

No migration has been applied to production. Before enabling the runtime storage adapter, explicitly approve:
- a Russian-data-localized storage region and contractual data-processing terms;
- provider pricing, egress/request charges, billing limits and account ownership;
- private bucket policy, encryption and bucket-scoped least-privilege credentials;
- tested backup, restore and retention/deletion procedures;
- an incident-response path while antivirus is deferred;
- maximum file sizes, allowed MIME types/extensions and retention periods.

Until these checks are complete, the runtime must continue to inject the disabled storage adapter and fail closed. No local or public storage fallback is permitted.
