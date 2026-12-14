import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { after, before, test } from 'node:test'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const wrangler = path.join(root, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
const database = 'tlotlang-private-cloud'
let persistDirectory

function runWrangler(args) {
  const result = spawnSync(process.execPath, [wrangler, ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false' },
  })
  if (result.error) throw result.error
  return result
}

function execute(sql) {
  return runWrangler([
    'd1', 'execute', database,
    '--config', 'wrangler.worker.jsonc',
    '--local',
    '--persist-to', persistDirectory,
    '--json',
    '--command', sql,
  ])
}

function assertSqlRejected(sql, message) {
  const result = execute(sql)
  assert.notEqual(result.status, 0, `Expected SQL to be rejected:\n${sql}\n${result.stdout}\n${result.stderr}`)
  assert.match(`${result.stdout}\n${result.stderr}`, message)
}

before(async () => {
  persistDirectory = await mkdtemp(path.join(tmpdir(), 'tlotlang-d1-integrity-'))
  const result = runWrangler([
    'd1', 'migrations', 'apply', database,
    '--config', 'wrangler.worker.jsonc',
    '--local',
    '--persist-to', persistDirectory,
    '--force',
  ])
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`)
  const repeated = runWrangler([
    'd1', 'migrations', 'apply', database,
    '--config', 'wrangler.worker.jsonc',
    '--local',
    '--persist-to', persistDirectory,
    '--force',
  ])
  assert.equal(repeated.status, 0, `${repeated.stdout}\n${repeated.stderr}`)
})

after(async () => {
  if (persistDirectory) await rm(persistDirectory, { recursive: true, force: true })
})

test('local Wrangler D1 enforces tenant ownership, constraints, scoped reads, and cascades', () => {
  const checksum = 'a'.repeat(64)
  const seed = `
    INSERT INTO users (id, email, full_name, created_at, updated_at)
      VALUES ('tenant-a', 'a@example.test', 'Tenant A', 1, 1),
             ('tenant-b', 'b@example.test', 'Tenant B', 1, 1);
    INSERT INTO authentication_accounts (provider, provider_subject, user_id, created_at)
      VALUES ('google', 'google-a', 'tenant-a', 1),
             ('google', 'google-b', 'tenant-b', 1);
    INSERT INTO email_verification_tokens (token_hash, user_id, expires_at, created_at)
      VALUES ('verify-a', 'tenant-a', 10, 1);
    INSERT INTO password_reset_tokens (token_hash, user_id, expires_at, created_at)
      VALUES ('reset-a', 'tenant-a', 10, 1);
    INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at)
      VALUES ('session-a', 'tenant-a', 'csrf-a', 1, 10);
    INSERT INTO oauth_states (state, provider, user_id, expires_at)
      VALUES ('oauth-a', 'google', 'tenant-a', 10);
    INSERT INTO accounts (id, user_id, provider, provider_user_id, email, token_data)
      VALUES ('account-a', 'tenant-a', 'google', 'drive-a', 'drive-a@example.test', 'test-ciphertext-a'),
             ('account-b', 'tenant-b', 'google', 'drive-b', 'drive-b@example.test', 'test-ciphertext-b'),
             ('account-c', 'tenant-a', 'dropbox', 'dropbox-a', 'dropbox-a@example.test', 'test-ciphertext-c');
    INSERT INTO user_preferences (user_id, default_account_id, updated_at)
      VALUES ('tenant-a', 'account-a', 1), ('tenant-b', 'account-b', 1);
    INSERT INTO upload_batches (id, user_id, created_at, status)
      VALUES ('batch-a', 'tenant-a', 1, 'Completed'),
             ('batch-b', 'tenant-b', 1, 'Completed');
    INSERT INTO upload_jobs (id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, status, started_at)
      VALUES ('job-a', 'tenant-a', 'batch-a', 'a.jpg', 'image/jpeg', 1, '${checksum}', 'account-a', 'Completed', 1),
             ('job-b', 'tenant-b', 'batch-b', 'b.jpg', 'image/jpeg', 1, '${checksum}', 'account-b', 'Completed', 1);
    INSERT INTO media (id, user_id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status)
      VALUES ('media-a', 'tenant-a', 'job-a', 'batch-a', 'a.jpg', 'image/jpeg', 1, '${checksum}', 'google', 'account-a', 'remote-a', '/', 1, 'verified'),
             ('media-b', 'tenant-b', 'job-b', 'batch-b', 'b.jpg', 'image/jpeg', 1, '${checksum}', 'google', 'account-b', 'remote-b', '/', 1, 'verified');
  `
  const seeded = execute(seed)
  assert.equal(seeded.status, 0, `${seeded.stdout}\n${seeded.stderr}`)

  const readA = execute("SELECT id FROM media WHERE user_id='tenant-a' AND id='media-b'")
  assert.equal(readA.status, 0, `${readA.stdout}\n${readA.stderr}`)
  assert.match(readA.stdout, /"results":\s*\[\s*\]/)

  assertSqlRejected(
    `INSERT INTO upload_jobs (id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, status, started_at) VALUES ('cross-job', 'tenant-a', 'batch-a', 'cross.jpg', 'image/jpeg', 1, '${'b'.repeat(64)}', 'account-b', 'Preparing', 2)`,
    /Upload job ownership mismatch/,
  )
  assertSqlRejected(
    `INSERT INTO media (id, user_id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status) VALUES ('cross-media', 'tenant-a', 'job-b', 'batch-b', 'cross.jpg', 'image/jpeg', 1, '${'c'.repeat(64)}', 'google', 'account-b', 'remote-cross', '/', 2, 'verified')`,
    /Media ownership mismatch/,
  )
  assertSqlRejected(
    "INSERT INTO accounts (id, user_id, provider, provider_user_id, email, token_data) VALUES ('orphan-account', NULL, 'google', 'orphan', 'orphan@example.test', 'test')",
    /Storage account requires an owner/,
  )
  assertSqlRejected(
    "INSERT INTO accounts (id, user_id, provider, provider_user_id, email, token_data) VALUES ('duplicate-account', 'tenant-a', 'google', 'drive-a', 'duplicate@example.test', 'test')",
    /UNIQUE constraint failed/,
  )
  assertSqlRejected(
    "INSERT INTO user_preferences (user_id, default_account_id, updated_at) VALUES ('tenant-a', 'account-b', 1)",
    /Default storage account must be connected and owned by the user/,
  )
  const accountDelete = execute(`
    UPDATE user_preferences SET default_account_id='account-c' WHERE user_id='tenant-a';
    DELETE FROM accounts WHERE id='account-c';
    SELECT default_account_id FROM user_preferences WHERE user_id='tenant-a';
  `)
  assert.equal(accountDelete.status, 0, `${accountDelete.stdout}\n${accountDelete.stderr}`)
  assert.match(accountDelete.stdout, /"default_account_id":\s*null/)
  const statusChange = execute("UPDATE accounts SET status='reconnect_required' WHERE id='account-b'; SELECT default_account_id FROM user_preferences WHERE user_id='tenant-b'")
  assert.equal(statusChange.status, 0, `${statusChange.stdout}\n${statusChange.stderr}`)
  assert.match(statusChange.stdout, /"default_account_id":\s*null/)
  assertSqlRejected(
    `INSERT INTO media (id, user_id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status) VALUES ('duplicate-checksum', 'tenant-a', 'job-a', 'batch-a', 'duplicate.jpg', 'image/jpeg', 1, '${checksum}', 'google', 'account-a', 'remote-duplicate', '/', 2, 'verified')`,
    /UNIQUE constraint failed/,
  )

  const removeTenantA = execute("DELETE FROM users WHERE id='tenant-a'")
  assert.equal(removeTenantA.status, 0, `${removeTenantA.stdout}\n${removeTenantA.stderr}`)
  const remaining = execute(`
    SELECT
      (SELECT count(*) FROM accounts WHERE user_id='tenant-a') AS accounts,
      (SELECT count(*) FROM authentication_accounts WHERE user_id='tenant-a') AS authentication_accounts,
      (SELECT count(*) FROM email_verification_tokens WHERE user_id='tenant-a') AS email_verification_tokens,
      (SELECT count(*) FROM password_reset_tokens WHERE user_id='tenant-a') AS password_reset_tokens,
      (SELECT count(*) FROM sessions WHERE user_id='tenant-a') AS sessions,
      (SELECT count(*) FROM oauth_states WHERE user_id='tenant-a') AS oauth_states,
      (SELECT count(*) FROM user_preferences WHERE user_id='tenant-a') AS user_preferences,
      (SELECT count(*) FROM upload_batches WHERE user_id='tenant-a') AS upload_batches,
      (SELECT count(*) FROM upload_jobs WHERE user_id='tenant-a') AS upload_jobs,
      (SELECT count(*) FROM media WHERE user_id='tenant-a') AS media
  `)
  assert.equal(remaining.status, 0, `${remaining.stdout}\n${remaining.stderr}`)
  for (const table of [
    'accounts',
    'authentication_accounts',
    'email_verification_tokens',
    'password_reset_tokens',
    'sessions',
    'oauth_states',
    'user_preferences',
    'upload_batches',
    'upload_jobs',
    'media',
  ]) {
    assert.match(remaining.stdout, new RegExp(`"${table}":\\s*0`))
  }

  const tenantBStillPresent = execute("SELECT count(*) AS count FROM media WHERE user_id='tenant-b' AND id='media-b'")
  assert.equal(tenantBStillPresent.status, 0, `${tenantBStillPresent.stdout}\n${tenantBStillPresent.stderr}`)
  assert.match(tenantBStillPresent.stdout, /"count":\s*1/)
})
