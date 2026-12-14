ALTER TABLE upload_jobs ADD COLUMN session_data TEXT;
ALTER TABLE upload_jobs ADD COLUMN session_expires_at INTEGER;
ALTER TABLE media ADD COLUMN provider_checksum TEXT;
ALTER TABLE media ADD COLUMN provider_checksum_type TEXT;

CREATE INDEX upload_jobs_session_expiry_idx ON upload_jobs(session_expires_at);

CREATE UNIQUE INDEX upload_jobs_active_checksum_idx
  ON upload_jobs(user_id, checksum)
  WHERE status IN ('Preparing', 'Uploading', 'Verifying');
