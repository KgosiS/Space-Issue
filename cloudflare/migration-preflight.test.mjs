import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { after, before, test } from 'node:test'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const wrangler = path.join(root, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
const preflight = path.join(root, 'scripts', 'd1-migration-preflight.mjs')
const databaseName = 'tlotlang-private-cloud'
let persistDirectory

function runNode(script, args = []) {
  return spawnSync(process.execPath, [script, ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false' },
  })
}

function execute(sql) {
  return spawnSync(process.execPath, [
    wrangler,
    'd1', 'execute', databaseName,
    '--config', 'wrangler.worker.jsonc',
    '--local',
    '--persist-to', persistDirectory,
    '--command', sql,
  ], {
    cwd: root,
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false' },
  })
}

before(async () => {
  persistDirectory = await mkdtemp(path.join(tmpdir(), 'tlotlang-migration-preflight-'))
})

after(async () => {
  if (persistDirectory) await rm(persistDirectory, { recursive: true, force: true })
})

test('local D1 migration preflight blocks duplicate active checksums without changing rows', async () => {
  const fresh = runNode(preflight, ['--persist-to', persistDirectory])
  assert.equal(fresh.status, 0, fresh.stderr)
  assert.match(fresh.stdout, /fresh-install preflight passed/)

  const schema = await Promise.all([1, 2, 3].map(version =>
    readFile(new URL(`../migrations/000${version}_${[
      '',
      'initial',
      'auth_rate_limits',
      'provider_preferences',
    ][version]}.sql`, import.meta.url), 'utf8')))
  const migrated = execute(schema.join('\n'))
  assert.equal(migrated.status, 0, migrated.stderr)

  const seeded = execute(`
    INSERT INTO users (id, email, full_name, created_at, updated_at)
      VALUES ('tenant-a', 'a@example.test', 'Tenant A', 1, 1);
    INSERT INTO accounts (id, user_id, provider, provider_user_id, email, token_data)
      VALUES ('account-a', 'tenant-a', 'google', 'google-a', 'a@example.test', 'ciphertext');
    INSERT INTO upload_batches (id, user_id, created_at, status)
      VALUES ('batch-a', 'tenant-a', 1, 'Uploading');
    INSERT INTO upload_jobs (
      id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, status, started_at
    ) VALUES
      ('job-a', 'tenant-a', 'batch-a', 'a.jpg', 'image/jpeg', 1, '${'a'.repeat(64)}', 'account-a', 'Preparing', 1),
      ('job-b', 'tenant-a', 'batch-a', 'b.jpg', 'image/jpeg', 1, '${'a'.repeat(64)}', 'account-a', 'Uploading', 1);
  `)
  assert.equal(seeded.status, 0, seeded.stderr)

  const conflict = runNode(preflight, ['--persist-to', persistDirectory])
  assert.notEqual(conflict.status, 0)
  assert.match(conflict.stderr, /1 duplicate active upload checksum group/)
  assert.equal(conflict.stderr.includes('tenant-a'), false)
  assert.equal(conflict.stderr.includes('a'.repeat(64)), false)

  const unchanged = execute('SELECT COUNT(*) AS count FROM upload_jobs')
  assert.equal(unchanged.status, 0, unchanged.stderr)
  assert.match(unchanged.stdout, /"count":\s*2/)
})
