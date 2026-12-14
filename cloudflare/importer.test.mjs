import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { spawnSync } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { after, before, test } from 'node:test'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const wrangler = path.join(root, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
const importer = path.join(root, 'scripts', 'import-sqlite-to-d1.mjs')
const databaseName = 'tlotlang-private-cloud'
let sourceDirectory
let targetDirectory
let sourcePath

function runWrangler(args) {
  const result = spawnSync(process.execPath, [wrangler, ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false' },
  })
  if (result.error) throw result.error
  assert.equal(result.status, 0, 'Wrangler operation failed without exposing its output')
  return result.stdout
}

function query(sql) {
  const output = runWrangler([
    'd1', 'execute', databaseName,
    '--config', 'wrangler.worker.jsonc',
    '--local',
    '--persist-to', targetDirectory,
    '--json',
    '--command', sql,
  ])
  return JSON.parse(output).flatMap(result => result.results ?? [])
}

function runImporter() {
  return spawnSync(process.execPath, [
    importer,
    '--source', sourcePath,
    '--persist-to', targetDirectory,
  ], {
    cwd: root,
    encoding: 'utf8',
    timeout: 180_000,
    env: { ...process.env, NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false' },
  })
}

before(async () => {
  sourceDirectory = await mkdtemp(path.join(tmpdir(), 'tlotlang-import-source-'))
  targetDirectory = await mkdtemp(path.join(tmpdir(), 'tlotlang-import-target-'))
  sourcePath = path.join(sourceDirectory, 'disposable-source.sqlite')
  const source = new DatabaseSync(sourcePath)
  source.exec('PRAGMA foreign_keys=ON')
  source.exec(await readFile(new URL('../migrations/0001_initial.sql', import.meta.url), 'utf8'))
  source.exec(await readFile(new URL('../migrations/0002_auth_rate_limits.sql', import.meta.url), 'utf8'))

  const now = Date.now()
  source.prepare(`
    INSERT INTO users(id, email, full_name, password_hash, email_verified_at, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?)
  `).run(
    'stable-user-id-a', 'a@example.test', 'Tenant A', 'scrypt$legacy-salt$' + 'a'.repeat(128), now, now, now,
    'stable-user-id-b', 'b@example.test', 'Tenant B', null, now, now, now,
  )
  source.prepare(`
    INSERT INTO authentication_accounts(provider, provider_subject, user_id, created_at)
    VALUES ('google', 'google-subject-a', 'stable-user-id-a', ?)
  `).run(now)
  source.prepare(`
    INSERT INTO email_verification_tokens(token_hash, user_id, expires_at, created_at)
    VALUES ('verification-hash-a', 'stable-user-id-a', ?, ?)
  `).run(now + 60_000, now)
  source.prepare(`
    INSERT INTO password_reset_tokens(token_hash, user_id, expires_at, created_at)
    VALUES ('reset-hash-a', 'stable-user-id-a', ?, ?)
  `).run(now + 60_000, now)
  source.prepare(`
    INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at)
    VALUES ('session-hash-a', 'stable-user-id-a', 'csrf-token-a', ?, ?)
  `).run(now, now + 60_000)

  const ciphertextA = 'AQIDBAUGBwgJCgsM.AAECAwQFBgcICQoLDA0ODw==.opaque-encrypted-provider-token-a'
  const ciphertextB = 'AQIDBAUGBwgJCgsM.AAECAwQFBgcICQoLDA0ODw==.opaque-encrypted-provider-token-b'
  source.prepare(`
    INSERT INTO accounts(id, user_id, provider, provider_user_id, email, token_data)
    VALUES ('stable-account-id-a', 'stable-user-id-a', 'google', 'drive-a', 'drive-a@example.test', ?),
           ('stable-account-id-b', 'stable-user-id-b', 'dropbox', 'dropbox-b', 'dropbox-b@example.test', ?)
  `).run(ciphertextA, ciphertextB)
  source.prepare(`
    INSERT INTO upload_batches(id, user_id, created_at, status)
    VALUES ('stable-batch-id-a', 'stable-user-id-a', ?, 'Completed'),
           ('stable-batch-id-b', 'stable-user-id-b', ?, 'Completed')
  `).run(now, now)
  source.prepare(`
    INSERT INTO upload_jobs(id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, status, started_at)
    VALUES ('stable-job-id-a', 'stable-user-id-a', 'stable-batch-id-a', 'a.jpg', 'image/jpeg', 1, ?, 'stable-account-id-a', 'Completed', ?),
           ('stable-job-id-b', 'stable-user-id-b', 'stable-batch-id-b', 'b.jpg', 'image/jpeg', 1, ?, 'stable-account-id-b', 'Completed', ?)
  `).run('a'.repeat(64), now, 'b'.repeat(64), now)
  source.prepare(`
    INSERT INTO media(id, user_id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status)
    VALUES ('stable-media-id-a', 'stable-user-id-a', 'stable-job-id-a', 'stable-batch-id-a', 'a.jpg', 'image/jpeg', 1, ?, 'google', 'stable-account-id-a', 'remote-a', '/', ?, 'verified'),
           ('stable-media-id-b', 'stable-user-id-b', 'stable-job-id-b', 'stable-batch-id-b', 'b.jpg', 'image/jpeg', 1, ?, 'dropbox', 'stable-account-id-b', 'remote-b', '/', ?, 'verified')
  `).run('a'.repeat(64), now, 'b'.repeat(64), now)
  source.prepare(`
    INSERT INTO google_auth_states(state_hash, nonce, expires_at) VALUES ('temporary-google-state', 'temporary-nonce', ?)
  `).run(now + 60_000)
  source.prepare(`
    INSERT INTO oauth_states(state, provider, user_id, expires_at)
    VALUES ('temporary-storage-state', 'google', 'stable-user-id-a', ?)
  `).run(now + 60_000)
  source.close()

  runWrangler([
    'd1', 'migrations', 'apply', databaseName,
    '--config', 'wrangler.worker.jsonc',
    '--local',
    '--persist-to', targetDirectory,
    '--force',
  ])
})

after(async () => {
  if (sourceDirectory) await rm(sourceDirectory, { recursive: true, force: true })
  if (targetDirectory) await rm(targetDirectory, { recursive: true, force: true })
})

test('local SQLite importer is repeatable and preserves user IDs, sessions, and token ciphertext', () => {
  const first = runImporter()
  assert.equal(first.status, 0, 'First import failed without displaying source data')
  assert.match(first.stdout, /users=2/)
  assert.equal(first.stdout.includes('opaque-encrypted-provider-token-a'), false)

  const second = runImporter()
  assert.equal(second.status, 0, 'Repeat import failed without displaying source data')

  const users = query("SELECT id, email, password_hash FROM users ORDER BY id")
  assert.deepEqual(users.map(user => user.id), ['stable-user-id-a', 'stable-user-id-b'])
  assert.equal(users[0].password_hash, `scrypt$legacy-salt$${'a'.repeat(128)}`)
  const accounts = query("SELECT id, user_id, token_data FROM accounts ORDER BY id")
  assert.equal(accounts[0].token_data, 'AQIDBAUGBwgJCgsM.AAECAwQFBgcICQoLDA0ODw==.opaque-encrypted-provider-token-a')
  assert.equal(accounts[1].token_data, 'AQIDBAUGBwgJCgsM.AAECAwQFBgcICQoLDA0ODw==.opaque-encrypted-provider-token-b')
  assert.deepEqual(accounts.map(account => account.user_id), ['stable-user-id-a', 'stable-user-id-b'])
  assert.deepEqual(query('SELECT token_hash, user_id, csrf_token FROM sessions'), [{
    token_hash: 'session-hash-a',
    user_id: 'stable-user-id-a',
    csrf_token: 'csrf-token-a',
  }])
  assert.equal(query('SELECT id FROM media ORDER BY id').length, 2)
  assert.equal(query('SELECT COUNT(*) AS count FROM google_auth_states')[0].count, 0)
  assert.equal(query('SELECT COUNT(*) AS count FROM oauth_states')[0].count, 0)
  assert.equal(query('SELECT COUNT(*) AS count FROM users')[0].count, 2)

  runWrangler([
    'd1', 'execute', databaseName,
    '--config', 'wrangler.worker.jsonc',
    '--local',
    '--persist-to', targetDirectory,
    '--command', "UPDATE accounts SET token_data='do-not-overwrite' WHERE id='stable-account-id-a'",
  ])
  const conflict = runImporter()
  assert.notEqual(conflict.status, 0)
  assert.equal(conflict.stdout.includes('do-not-overwrite'), false)
  assert.equal(conflict.stderr.includes('opaque-encrypted-provider-token-a'), false)
  assert.equal(query("SELECT token_data FROM accounts WHERE id='stable-account-id-a'")[0].token_data, 'do-not-overwrite')

  const source = new DatabaseSync(sourcePath, { readOnly: true })
  assert.equal(source.prepare('SELECT COUNT(*) AS count FROM users').get().count, 2)
  assert.deepEqual(source.prepare('PRAGMA foreign_key_check').all(), [])
  source.close()

  const mutableSource = new DatabaseSync(sourcePath)
  mutableSource.prepare("UPDATE upload_jobs SET status='Preparing' WHERE id=?").run('stable-job-id-a')
  mutableSource.prepare(`
    INSERT INTO upload_jobs(
      id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, status, started_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Uploading', ?)
  `).run(
    'duplicate-active-job',
    'stable-user-id-a',
    'stable-batch-id-a',
    'duplicate.jpg',
    'image/jpeg',
    1,
    'a'.repeat(64),
    'stable-account-id-a',
    Date.now(),
  )
  mutableSource.close()
  const targetJobCount = query('SELECT COUNT(*) AS count FROM upload_jobs')[0].count
  const duplicateActive = runImporter()
  assert.notEqual(duplicateActive.status, 0)
  assert.match(duplicateActive.stderr, /duplicate active upload checksums/i)
  assert.equal(duplicateActive.stderr.includes('stable-user-id-a'), false)
  assert.equal(query('SELECT COUNT(*) AS count FROM upload_jobs')[0].count, targetJobCount)

  const cleanupSource = new DatabaseSync(sourcePath)
  cleanupSource.prepare('DELETE FROM upload_jobs WHERE id=?').run('duplicate-active-job')
  cleanupSource.prepare("UPDATE upload_jobs SET status='Completed' WHERE id=?").run('stable-job-id-a')
  cleanupSource.close()
})
