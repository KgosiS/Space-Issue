ALTER TABLE accounts ADD COLUMN files_sync_cursor TEXT;
ALTER TABLE accounts ADD COLUMN files_sync_status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE accounts ADD COLUMN files_sync_error TEXT;
ALTER TABLE accounts ADD COLUMN files_synced_at INTEGER;

CREATE TABLE provider_files (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  provider_file_id TEXT NOT NULL,
  name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  file_size INTEGER NOT NULL DEFAULT 0,
  folder_id TEXT,
  folder_path TEXT NOT NULL DEFAULT '/',
  provider_checksum TEXT,
  provider_checksum_type TEXT,
  modified_at INTEGER,
  is_folder INTEGER NOT NULL DEFAULT 0,
  is_deleted INTEGER NOT NULL DEFAULT 0,
  indexed_at INTEGER NOT NULL,
  UNIQUE(account_id, provider_file_id),
  FOREIGN KEY(user_id, account_id) REFERENCES accounts(user_id, id) ON DELETE CASCADE
);

CREATE INDEX provider_files_user_account_idx
  ON provider_files(user_id, account_id, is_deleted, is_folder);
CREATE INDEX provider_files_folder_idx ON provider_files(account_id, folder_id);
