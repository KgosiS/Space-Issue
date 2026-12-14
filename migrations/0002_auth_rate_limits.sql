CREATE TABLE auth_rate_limits (
  bucket TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  attempts INTEGER NOT NULL CHECK (attempts > 0)
);

CREATE INDEX auth_rate_limits_window_idx ON auth_rate_limits(window_start);
