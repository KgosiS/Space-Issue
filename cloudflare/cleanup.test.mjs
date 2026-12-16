import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import worker from './worker.js'

const migrationPaths = [
  new URL('../migrations/0001_initial.sql', import.meta.url),
  new URL('../migrations/0002_auth_rate_limits.sql', import.meta.url),
  new URL('../migrations/0003_provider_preferences.sql', import.meta.url),
  new URL('../migrations/0004_direct_upload_sessions.sql', import.meta.url),
  new URL('../migrations/0005_password_recovery_codes.sql', import.meta.url),
  new URL('../migrations/0006_provider_file_index.sql', import.meta.url),
]

class LocalStatement {
  constructor(database, sql, values = []) {
    this.database = database
    this.sql = sql
    this.values = values
  }

  bind(...values) {
    return new LocalStatement(this.database, this.sql, values)
  }

  run() {
    const result = this.database.prepare(this.sql).run(...this.values)
    return { success: true, meta: { changes: Number(result.changes) } }
  }
}

test('scheduled cleanup expires abandoned sessions and tokens without deleting provider files or accounts', async t => {
  const database = new DatabaseSync(':memory:')
  t.after(() => database.close())
  database.exec('PRAGMA foreign_keys=ON')
  for (const migration of migrationPaths) database.exec(await readFile(migration, 'utf8'))

  const now = Date.now()
  database.prepare(`
    INSERT INTO users(id, email, full_name, email_verified_at, created_at, updated_at)
    VALUES ('user-a', 'a@example.test', 'User A', ?, ?, ?)
  `).run(now, now, now)
  database.prepare(`
    INSERT INTO accounts(id, user_id, provider, provider_user_id, email, token_data)
    VALUES ('account-a', 'user-a', 'google', 'provider-a', 'drive@example.test', 'encrypted-token-ciphertext')
  `).run()
  database.prepare("INSERT INTO upload_batches(id, user_id, created_at, status) VALUES ('batch-a', 'user-a', ?, 'Uploading')")
    .run(now - 100_000)
  database.prepare(`
    INSERT INTO upload_jobs(id, user_id, batch_id, filename, mime_type, file_size, checksum,
      account_id, status, started_at, session_data, session_expires_at)
    VALUES ('job-a', 'user-a', 'batch-a', 'photo.jpg', 'image/jpeg', 1, ?, 'account-a',
      'Uploading', ?, '{"uploadUrl":"temporary-secret"}', ?)
  `).run('a'.repeat(64), now - 100_000, now - 1)
  database.prepare(`
    INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at)
    VALUES ('expired-session', 'user-a', 'csrf-old', ?, ?), ('live-session', 'user-a', 'csrf-live', ?, ?)
  `).run(now - 20_000, now - 1, now, now + 60_000)
  database.prepare("INSERT INTO google_auth_states(state_hash, nonce, expires_at) VALUES ('expired-google', 'nonce', ?)")
    .run(now - 1)
  database.prepare("INSERT INTO oauth_states(state, provider, user_id, expires_at) VALUES ('expired-oauth', 'google', 'user-a', ?)")
    .run(now - 1)
  database.prepare("INSERT INTO email_verification_tokens(token_hash, user_id, expires_at, created_at) VALUES ('expired-email', 'user-a', ?, ?)")
    .run(now - 1, now - 100_000)
  database.prepare("INSERT INTO password_reset_tokens(token_hash, user_id, expires_at, created_at) VALUES ('expired-reset', 'user-a', ?, ?)")
    .run(now - 1, now - 100_000)
  database.prepare("INSERT INTO password_recovery_codes(code_hash, user_id, created_at, expires_at, used_at) VALUES ('expired-code', 'user-a', ?, ?, NULL)")
    .run(now - 100_000, now - 1)
  database.prepare("INSERT INTO auth_rate_limits(bucket, window_start, attempts) VALUES ('old-limit', ?, 1)")
    .run(now - 25 * 60 * 60 * 1000)

  const env = {
    DB: {
      prepare: sql => new LocalStatement(database, sql),
      batch(statements) {
        database.exec('BEGIN')
        try {
          const results = statements.map(statement => statement.run())
          database.exec('COMMIT')
          return results
        } catch (error) {
          database.exec('ROLLBACK')
          throw error
        }
      },
    },
  }
  await worker.scheduled({}, env)

  const job = database.prepare('SELECT status, error, session_data, session_expires_at FROM upload_jobs WHERE id=?')
    .get('job-a')
  assert.equal(job.status, 'Failed')
  assert.match(job.error, /session expired/)
  assert.equal(job.session_data, null)
  assert.equal(job.session_expires_at, null)
  assert.equal(database.prepare('SELECT status FROM upload_batches WHERE id=?').get('batch-a').status, 'Failed')
  assert.deepEqual(
    database.prepare('SELECT token_hash FROM sessions ORDER BY token_hash').all().map(row => row.token_hash),
    ['live-session'],
  )
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM google_auth_states').get().count, 0)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM oauth_states').get().count, 0)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM email_verification_tokens').get().count, 0)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM password_reset_tokens').get().count, 0)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM password_recovery_codes').get().count, 0)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM auth_rate_limits').get().count, 0)
  assert.equal(
    database.prepare('SELECT token_data FROM accounts WHERE id=?').get('account-a').token_data,
    'encrypted-token-ciphertext',
  )
})
