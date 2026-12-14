import { DatabaseSync } from 'node:sqlite'
import { spawnSync } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const workerConfigPath = path.join(root, 'wrangler.worker.jsonc')
const wranglerPath = path.join(root, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
const tables = [
  { name: 'users', columns: ['id', 'email', 'full_name', 'password_hash', 'email_verified_at', 'created_at', 'updated_at', 'disabled_at'], keys: ['id'] },
  { name: 'authentication_accounts', columns: ['provider', 'provider_subject', 'user_id', 'created_at'], keys: ['provider', 'provider_subject'] },
  { name: 'email_verification_tokens', columns: ['token_hash', 'user_id', 'expires_at', 'created_at'], keys: ['token_hash'] },
  { name: 'password_reset_tokens', columns: ['token_hash', 'user_id', 'expires_at', 'created_at'], keys: ['token_hash'] },
  { name: 'sessions', columns: ['token_hash', 'user_id', 'csrf_token', 'created_at', 'expires_at'], keys: ['token_hash'] },
  { name: 'accounts', columns: ['id', 'user_id', 'provider', 'provider_user_id', 'email', 'display_name', 'token_data', 'storage_total', 'storage_used', 'storage_available', 'last_synced_at', 'status'], keys: ['id'] },
  { name: 'upload_batches', columns: ['id', 'user_id', 'created_at', 'status'], keys: ['id'] },
  { name: 'upload_jobs', columns: ['id', 'user_id', 'batch_id', 'filename', 'mime_type', 'file_size', 'checksum', 'account_id', 'group_name', 'provider_file_id', 'status', 'bytes_transferred', 'error', 'started_at', 'completed_at'], keys: ['id'] },
  { name: 'media', columns: ['id', 'user_id', 'job_id', 'batch_id', 'original_filename', 'mime_type', 'file_size', 'checksum', 'provider', 'account_id', 'provider_file_id', 'folder', 'uploaded_at', 'verification_status'], keys: ['id'] },
]

function parseArguments(args) {
  const options = {}
  for (let index = 0; index < args.length; index++) {
    const option = args[index]
    if (!['--source', '--persist-to'].includes(option) || !args[index + 1]) {
      throw new Error('Usage: node scripts/import-sqlite-to-d1.mjs --source <sqlite-file> --persist-to <isolated-directory>')
    }
    options[option] = args[++index]
  }
  if (!options['--source'] || !options['--persist-to']) {
    throw new Error('Usage: node scripts/import-sqlite-to-d1.mjs --source <sqlite-file> --persist-to <isolated-directory>')
  }
  return {
    sourcePath: path.resolve(options['--source']),
    persistPath: path.resolve(options['--persist-to']),
  }
}

function sqlLiteral(value) {
  if (value === null) return 'NULL'
  if (typeof value === 'string') return `'${value.replaceAll("'", "''")}'`
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  if (typeof value === 'bigint') return value.toString()
  if (value instanceof Uint8Array) return `X'${Buffer.from(value).toString('hex')}'`
  throw new Error('Source database contains a value type that cannot be imported safely.')
}

function primaryKey(row, keys) {
  return JSON.stringify(keys.map(key => row[key]))
}

function buildKeyWhere(rows, keys) {
  return rows.map(row => `(${keys.map(key => `${key}=${sqlLiteral(row[key])}`).join(' AND ')})`).join(' OR ')
}

function wrangler(args) {
  const result = spawnSync(process.execPath, [wranglerPath, ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 180_000,
    maxBuffer: 16 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false' },
  })
  if (result.error) throw new Error('Could not run the local Wrangler D1 command.')
  if (result.status !== 0) throw new Error(`Local D1 import command failed (exit ${result.status}). Sensitive row values were not logged.`)
  return result.stdout
}

function assertExactRows(table, sourceRows, existingRows, allowMissing) {
  const byKey = new Map(existingRows.map(row => [primaryKey(row, table.keys), row]))
  for (const sourceRow of sourceRows) {
    const existing = byKey.get(primaryKey(sourceRow, table.keys))
    if (!existing) {
      if (!allowMissing) throw new Error(`Post-import verification failed for ${table.name}; rerun after resolving the target issue.`)
      continue
    }
    const identical = table.columns.every(column => existing[column] === sourceRow[column])
    if (!identical) throw new Error(`Target has a conflicting ${table.name} record; no existing values were overwritten.`)
  }
}

function insertStatement(table, row) {
  return `INSERT OR IGNORE INTO ${table.name} (${table.columns.join(', ')}) VALUES (${table.columns.map(column => sqlLiteral(row[column])).join(', ')});`
}

async function writeAndExecute(databaseName, persistPath, statements) {
  const directory = await mkdtemp(path.join(tmpdir(), 'tlotlang-auth-import-'))
  const sqlPath = path.join(directory, 'import.sql')
  try {
    await writeFile(sqlPath, `${statements.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 })
    wrangler([
      'd1', 'execute', databaseName,
      '--config', workerConfigPath,
      '--local',
      '--persist-to', persistPath,
      '--file', sqlPath,
    ])
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

async function queryTargetRows(databaseName, persistPath, sourceRows) {
  const queries = []
  for (const table of tables) {
    const rows = sourceRows.get(table.name)
    if (!rows.length) {
      queries.push({ table, sql: `SELECT ${table.columns.join(', ')} FROM ${table.name} LIMIT 0` })
      continue
    }
    for (let index = 0; index < rows.length; index += 20) {
      const part = rows.slice(index, index + 20)
      queries.push({
        table,
        sql: `SELECT ${table.columns.join(', ')} FROM ${table.name} WHERE ${buildKeyWhere(part, table.keys)}`,
      })
    }
  }

  const rowsByTable = new Map(tables.map(table => [table.name, []]))
  for (let index = 0; index < queries.length;) {
    const batch = []
    let length = 0
    while (index < queries.length && (batch.length === 0 || length + queries[index].sql.length < 256_000)) {
      const query = queries[index++]
      batch.push(query)
      length += query.sql.length
    }
    const output = await executeSqlFile(databaseName, persistPath, batch.map(query => query.sql).join(';\n'), true)
    const results = JSON.parse(output)
    if (results.length !== batch.length) throw new Error('D1 target verification returned an unexpected result shape.')
    batch.forEach((query, resultIndex) => {
      rowsByTable.get(query.table.name).push(...(results[resultIndex].results ?? []))
    })
  }
  return rowsByTable
}

async function executeSqlFile(databaseName, persistPath, sql, json = false) {
  const directory = await mkdtemp(path.join(tmpdir(), 'tlotlang-auth-import-'))
  const sqlPath = path.join(directory, 'statements.sql')
  try {
    await writeFile(sqlPath, `${sql}\n`, { encoding: 'utf8', mode: 0o600 })
    const args = [
      'd1', 'execute', databaseName,
      '--config', workerConfigPath,
      '--local',
      '--persist-to', persistPath,
      '--file', sqlPath,
    ]
    if (json) args.push('--json')
    return wrangler(args)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

export async function importSqliteToLocalD1(sourcePath, persistPath) {
  const source = new DatabaseSync(sourcePath, { readOnly: true })
  try {
    const userColumns = new Set(source.prepare('PRAGMA table_info(users)').all().map(row => row.name))
    if (!userColumns.has('id')) throw new Error('Source must first be upgraded to the current multi-tenant SQLite schema.')
    const violations = source.prepare('PRAGMA foreign_key_check').all()
    if (violations.length) throw new Error('Source database has foreign-key violations; correct the disposable source copy first.')
    for (const table of tables) {
      const actualColumns = new Set(source.prepare(`PRAGMA table_info(${table.name})`).all().map(row => row.name))
      if (table.columns.some(column => !actualColumns.has(column))) {
        throw new Error(`Source table ${table.name} is missing required columns; upgrade a disposable copy before importing.`)
      }
    }

    const unowned = source.prepare(`
      SELECT
        (SELECT COUNT(*) FROM authentication_accounts WHERE user_id IS NULL) +
        (SELECT COUNT(*) FROM email_verification_tokens WHERE user_id IS NULL) +
        (SELECT COUNT(*) FROM password_reset_tokens WHERE user_id IS NULL) +
        (SELECT COUNT(*) FROM sessions WHERE user_id IS NULL) +
        (SELECT COUNT(*) FROM accounts WHERE user_id IS NULL) +
        (SELECT COUNT(*) FROM upload_batches WHERE user_id IS NULL) +
        (SELECT COUNT(*) FROM upload_jobs WHERE user_id IS NULL) +
        (SELECT COUNT(*) FROM media WHERE user_id IS NULL) AS count
    `).get().count
    if (unowned) {
      throw new Error('Source contains legacy unowned records. Apply the existing OWNER_EMAIL/OWNER_PASSWORD_HASH migration to a disposable copy first.')
    }
    const duplicateActiveUploads = source.prepare(`
      SELECT 1
      FROM upload_jobs
      WHERE status IN ('Preparing', 'Uploading', 'Verifying')
      GROUP BY user_id, checksum
      HAVING COUNT(*) > 1
      LIMIT 1
    `).get()
    if (duplicateActiveUploads) {
      throw new Error('Source contains duplicate active upload checksums for a tenant. Reconcile a disposable source copy before importing.')
    }

    const config = JSON.parse(await readFile(workerConfigPath, 'utf8'))
    const databaseName = config.d1_databases?.find(binding => binding.binding === 'DB')?.database_name
    if (!databaseName) throw new Error('Worker D1 database name is missing from its Wrangler configuration.')

    const sourceRows = new Map()
    for (const table of tables) {
      sourceRows.set(table.name, source.prepare(`SELECT ${table.columns.join(', ')} FROM ${table.name}`).all())
    }

    const existingRows = await queryTargetRows(databaseName, persistPath, sourceRows)
    for (const table of tables) {
      const rows = sourceRows.get(table.name)
      assertExactRows(table, rows, existingRows.get(table.name), true)
    }

    const inserts = []
    for (const table of tables) {
      for (const row of sourceRows.get(table.name)) inserts.push(insertStatement(table, row))
    }
    for (let index = 0; index < inserts.length; index += 500) {
      await writeAndExecute(databaseName, persistPath, inserts.slice(index, index + 500))
    }

    const importedRows = await queryTargetRows(databaseName, persistPath, sourceRows)
    for (const table of tables) {
      const rows = sourceRows.get(table.name)
      assertExactRows(table, rows, importedRows.get(table.name), false)
    }

    return Object.fromEntries(tables.map(table => [table.name, sourceRows.get(table.name).length]))
  } finally {
    source.close()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const { sourcePath, persistPath } = parseArguments(process.argv.slice(2))
    const counts = await importSqliteToLocalD1(sourcePath, persistPath)
    console.log(`Local SQLite import verified: ${Object.entries(counts).map(([table, count]) => `${table}=${count}`).join(', ')}`)
    console.log('Ephemeral Google/storage OAuth states were not imported. Source token ciphertext and IDs were copied unchanged.')
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Local SQLite import failed.')
    process.exitCode = 1
  }
}
