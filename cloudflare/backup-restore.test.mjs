import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const wrangler = path.join(root, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
const migrations = path.join(root, 'migrations')
const databaseId = '12345678-1234-1234-1234-123456789abc'

function runWrangler(cwd, args) {
  const result = spawnSync(process.execPath, [wrangler, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false' },
  })
  if (result.error) throw result.error
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`)
  return result
}

async function writeConfig(directory) {
  await writeFile(path.join(directory, 'wrangler.jsonc'), JSON.stringify({
    name: 'tlotlang-backup-rehearsal',
    main: path.join(root, 'cloudflare', 'worker.js'),
    compatibility_date: '2026-12-13',
    d1_databases: [{
      binding: 'DB',
      database_name: 'tlotlang-backup-rehearsal',
      database_id: databaseId,
      migrations_dir: migrations,
    }],
  }))
}

test('local D1 export restores account rows and exact encrypted-token ciphertext', async t => {
  const workspace = await mkdtemp(path.join(tmpdir(), 'tlotlang-d1-backup-'))
  t.after(() => rm(workspace, { recursive: true, force: true }))
  const source = path.join(workspace, 'source')
  const restored = path.join(workspace, 'restored')
  await Promise.all([source, restored].map(directory => mkdir(directory)))
  await Promise.all([writeConfig(source), writeConfig(restored)])

  const sourceConfig = ['--config', 'wrangler.jsonc', '--local']
  runWrangler(source, ['d1', 'migrations', 'apply', 'tlotlang-backup-rehearsal', ...sourceConfig, '--force'])
  runWrangler(source, [
    'd1', 'execute', 'tlotlang-backup-rehearsal', ...sourceConfig,
    '--command',
    `INSERT INTO users(id,email,full_name,created_at,updated_at) VALUES ('backup-user','backup@example.test','Backup User',1,1);
     INSERT INTO accounts(id,user_id,provider,provider_user_id,email,token_data) VALUES ('backup-account','backup-user','google','provider-user','drive@example.test','iv.tag.ciphertext-preserved-exactly');`,
  ])
  const backupPath = path.join(workspace, 'backup.sql')
  runWrangler(source, [
    'd1', 'export', 'tlotlang-backup-rehearsal', '--config', 'wrangler.jsonc',
    '--local', '--output', backupPath,
  ])
  const backupSql = await readFile(backupPath, 'utf8')
  assert.match(backupSql, /ciphertext-preserved-exactly/)

  runWrangler(restored, [
    'd1', 'execute', 'tlotlang-backup-rehearsal', '--config', 'wrangler.jsonc',
    '--local', '--file', backupPath,
  ])
  const restoredRows = runWrangler(restored, [
    'd1', 'execute', 'tlotlang-backup-rehearsal', '--config', 'wrangler.jsonc',
    '--local', '--json', '--command',
    "SELECT users.id AS user_id, accounts.id AS account_id, accounts.token_data FROM users JOIN accounts ON accounts.user_id=users.id WHERE users.id='backup-user'",
  ])
  assert.match(restoredRows.stdout, /backup-user/)
  assert.match(restoredRows.stdout, /backup-account/)
  assert.match(restoredRows.stdout, /iv\.tag\.ciphertext-preserved-exactly/)
  runWrangler(restored, [
    'd1', 'execute', 'tlotlang-backup-rehearsal', '--config', 'wrangler.jsonc',
    '--local', '--command', 'PRAGMA foreign_key_check',
  ])
})
