-- Persist the exact expiry of each short-lived presigned quarantine upload URL.
-- Existing pending rows remain NULL and are not retroactively expired.
ALTER TABLE document_versions
  ADD COLUMN IF NOT EXISTS upload_expires_at timestamptz;

CREATE INDEX IF NOT EXISTS document_versions_pending_upload_expiry_idx
  ON document_versions(upload_expires_at)
  WHERE upload_status='pending_upload' AND upload_expires_at IS NOT NULL;
