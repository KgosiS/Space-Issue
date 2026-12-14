CREATE TABLE password_recovery_codes (
  code_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  use_id TEXT
);

CREATE INDEX password_recovery_codes_user_idx ON password_recovery_codes(user_id);
CREATE INDEX password_recovery_codes_expires_idx ON password_recovery_codes(expires_at);
CREATE INDEX sessions_expires_idx ON sessions(expires_at);
CREATE INDEX google_auth_states_expires_idx ON google_auth_states(expires_at);
CREATE INDEX oauth_states_expires_idx ON oauth_states(expires_at);
CREATE INDEX email_verification_tokens_expires_idx ON email_verification_tokens(expires_at);
CREATE INDEX password_reset_tokens_expires_idx ON password_reset_tokens(expires_at);
CREATE INDEX upload_jobs_batch_status_idx ON upload_jobs(batch_id, user_id, status);
CREATE INDEX upload_batches_status_idx ON upload_batches(status, user_id, id);
