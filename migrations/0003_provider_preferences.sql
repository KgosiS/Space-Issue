CREATE TABLE user_preferences (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  default_account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX user_preferences_default_account_idx ON user_preferences(default_account_id);

CREATE TRIGGER user_preferences_default_owner_insert
BEFORE INSERT ON user_preferences
WHEN NEW.default_account_id IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM accounts
  WHERE id=NEW.default_account_id AND user_id=NEW.user_id AND status='connected'
)
BEGIN
  SELECT RAISE(ABORT, 'Default storage account must be connected and owned by the user');
END;

CREATE TRIGGER user_preferences_default_owner_update
BEFORE UPDATE OF user_id, default_account_id ON user_preferences
WHEN NEW.default_account_id IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM accounts
  WHERE id=NEW.default_account_id AND user_id=NEW.user_id AND status='connected'
)
BEGIN
  SELECT RAISE(ABORT, 'Default storage account must be connected and owned by the user');
END;

CREATE TRIGGER accounts_clear_unavailable_default
AFTER UPDATE OF status ON accounts
WHEN NEW.status <> 'connected'
BEGIN
  UPDATE user_preferences
  SET default_account_id=NULL, updated_at=CAST(strftime('%s', 'now') AS INTEGER) * 1000
  WHERE default_account_id=NEW.id;
END;
