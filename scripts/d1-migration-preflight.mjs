import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const wranglerPath = path.join(root, 'node_modules', 'wrangler', 'bin', 'wrangler.js')
const configPath = path.join(root, 'wrangler.worker.jsonc')
const databaseName = 'tlotlang-private-cloud'
const duplicateQuery = `
  SELECT COUNT(*) AS duplicate_active_groups
  FROM (
    SELECT user_id, checksum
    FROM upload_jobs
    WHERE status IN ('Preparing', 'Uploading', 'Verifying')
    GROUP BY user_id, checksum
    HAVING COUNT(*) > 1
  )
`

function parseArguments(args) {
  if (args.length !== 2 || args[0] !== '--persist-to' || !args[1]) {
    throw new Error('Usage: node scripts/d1-migration-preflight.mjs --persist-to <local-d1-directory>')
  }
  return path.resolve(args[1])
}

function queryD1(persistPath, sql) {
  const result = spawnSync(process.execPath, [
    wranglerPath,
    'd1', 'execute', databaseName,
    '--config', configPath,
    '--local',
    '--persist-to', persistPath,
    '--json',
    '--command', sql,
  ], {
    cwd: root,
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NO_COLOR: '1', WRANGLER_SEND_METRICS: 'false' },
  })
  if (result.error || result.status !== 0) {
    throw new Error('Could not complete the local D1 migration preflight.')
  }
  try {
    return JSON.parse(result.stdout).flatMap(entry => entry.results ?? [])
  } catch {
    throw new Error('Local D1 migration preflight returned an unexpected result.')
  }
}

export function preflightLocalD1(persistPath) {
  const columns = queryD1(persistPath, 'PRAGMA table_info(upload_jobs)')
  if (!columns.length) return { checked: false, duplicateGroups: 0 }

  const [result] = queryD1(persistPath, duplicateQuery)
  const duplicateGroups = Number(result?.duplicate_active_groups)
  if (!Number.isSafeInteger(duplicateGroups) || duplicateGroups < 0) {
    throw new Error('Local D1 migration preflight returned an unexpected result.')
  }
  if (duplicateGroups > 0) {
    throw new Error(`Local D1 contains ${duplicateGroups} duplicate active upload checksum group(s); review a backup before applying migrations.`)
  }
  return { checked: true, duplicateGroups }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const result = preflightLocalD1(parseArguments(process.argv.slice(2)))
    if (result.checked) console.log('Local D1 upload-migration preflight passed.')
    else console.log('Local D1 has no upload_jobs table; fresh-install preflight passed.')
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Local D1 migration preflight failed.')
    process.exitCode = 1
  }
}
