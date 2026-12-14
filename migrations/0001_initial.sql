CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  password_hash TEXT,
  email_verified_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  disabled_at INTEGER
);

CREATE TABLE authentication_accounts (
  provider TEXT NOT NULL,
  provider_subject TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (provider, provider_subject)
);

CREATE TABLE email_verification_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE password_reset_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE google_auth_states (
  state_hash TEXT PRIMARY KEY,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE oauth_states (
  state TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE TABLE accounts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_user_id TEXT NOT NULL,
  email TEXT NOT NULL,
  display_name TEXT,
  token_data TEXT NOT NULL,
  storage_total INTEGER,
  storage_used INTEGER,
  storage_available INTEGER,
  last_synced_at INTEGER,
  status TEXT NOT NULL DEFAULT 'connected',
  UNIQUE(user_id, provider, provider_user_id),
  UNIQUE(user_id, id)
);

CREATE TABLE upload_batches (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  status TEXT NOT NULL,
  UNIQUE(user_id, id)
);

CREATE TABLE upload_jobs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  batch_id TEXT NOT NULL,
  filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  file_size INTEGER NOT NULL,
  checksum TEXT NOT NULL,
  account_id TEXT NOT NULL,
  group_name TEXT NOT NULL DEFAULT '',
  provider_file_id TEXT,
  status TEXT NOT NULL,
  bytes_transferred INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  started_at INTEGER NOT NULL,
  completed_at INTEGER,
  UNIQUE(user_id, id),
  FOREIGN KEY(user_id, batch_id) REFERENCES upload_batches(user_id, id) ON DELETE CASCADE,
  FOREIGN KEY(user_id, account_id) REFERENCES accounts(user_id, id) ON DELETE CASCADE
);

CREATE TABLE media (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  job_id TEXT NOT NULL,
  batch_id TEXT NOT NULL,
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  file_size INTEGER NOT NULL,
  checksum TEXT NOT NULL,
  provider TEXT NOT NULL,
  account_id TEXT NOT NULL,
  provider_file_id TEXT NOT NULL,
  folder TEXT NOT NULL,
  uploaded_at INTEGER NOT NULL,
  verification_status TEXT NOT NULL,
  UNIQUE(user_id, job_id),
  FOREIGN KEY(user_id, job_id) REFERENCES upload_jobs(user_id, id) ON DELETE CASCADE,
  FOREIGN KEY(user_id, batch_id) REFERENCES upload_batches(user_id, id) ON DELETE CASCADE,
  FOREIGN KEY(user_id, account_id) REFERENCES accounts(user_id, id) ON DELETE CASCADE
);

CREATE INDEX authentication_accounts_user_idx ON authentication_accounts(user_id);
CREATE INDEX upload_jobs_batch_idx ON upload_jobs(batch_id);
CREATE INDEX media_uploaded_idx ON media(uploaded_at DESC);
CREATE INDEX sessions_user_idx ON sessions(user_id);
CREATE INDEX accounts_user_idx ON accounts(user_id);
CREATE INDEX upload_batches_user_idx ON upload_batches(user_id);
CREATE INDEX upload_jobs_user_idx ON upload_jobs(user_id, started_at DESC);
CREATE INDEX media_user_uploaded_idx ON media(user_id, uploaded_at DESC);
CREATE UNIQUE INDEX media_user_checksum_idx ON media(user_id, checksum);

CREATE TRIGGER accounts_owner_insert
BEFORE INSERT ON accounts
WHEN NEW.user_id IS NULL
BEGIN
  SELECT RAISE(ABORT, 'Storage account requires an owner');
END;

CREATE TRIGGER upload_batches_owner_insert
BEFORE INSERT ON upload_batches
WHEN NEW.user_id IS NULL
BEGIN
  SELECT RAISE(ABORT, 'Upload batch requires an owner');
END;

CREATE TRIGGER upload_jobs_owner_insert
BEFORE INSERT ON upload_jobs
WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE id=NEW.account_id AND user_id=NEW.user_id)
  OR NOT EXISTS (SELECT 1 FROM upload_batches WHERE id=NEW.batch_id AND user_id=NEW.user_id)
BEGIN
  SELECT RAISE(ABORT, 'Upload job ownership mismatch');
END;

CREATE TRIGGER upload_jobs_owner_update
BEFORE UPDATE OF user_id, account_id, batch_id ON upload_jobs
WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE id=NEW.account_id AND user_id=NEW.user_id)
  OR NOT EXISTS (SELECT 1 FROM upload_batches WHERE id=NEW.batch_id AND user_id=NEW.user_id)
BEGIN
  SELECT RAISE(ABORT, 'Upload job ownership mismatch');
END;

CREATE TRIGGER media_owner_insert
BEFORE INSERT ON media
WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE id=NEW.account_id AND user_id=NEW.user_id)
  OR NOT EXISTS (SELECT 1 FROM upload_jobs WHERE id=NEW.job_id AND user_id=NEW.user_id)
BEGIN
  SELECT RAISE(ABORT, 'Media ownership mismatch');
END;

CREATE TRIGGER media_owner_update
BEFORE UPDATE OF user_id, account_id, job_id, batch_id ON media
WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE id=NEW.account_id AND user_id=NEW.user_id)
  OR NOT EXISTS (SELECT 1 FROM upload_jobs WHERE id=NEW.job_id AND user_id=NEW.user_id)
  OR NOT EXISTS (SELECT 1 FROM upload_batches WHERE id=NEW.batch_id AND user_id=NEW.user_id)
BEGIN
  SELECT RAISE(ABORT, 'Media ownership mismatch');
END;
