import { createHash, createPublicKey, randomBytes, scryptSync, timingSafeEqual, createCipheriv, createDecipheriv, verify as verifySignature } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import express from 'express'
import multer from 'multer'
import { rateLimit } from 'express-rate-limit'
import { mkdir, unlink } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  downloadProviderFile,
  exchangeAuthorizationCode,
  getProviderAccount,
  makeAuthorizationUrl,
  providerReady,
  providerSummary,
  providers,
  refreshProviderToken,
  verifyProviderFile,
  uploadProviderFile,
} from './providers.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const dataDirectory = path.resolve(process.env.DATA_DIRECTORY ?? path.join(root, 'data'))
const tempDirectory = path.join(dataDirectory, 'uploads')
await mkdir(tempDirectory, { recursive: true })

const app = express()
const port = Number(process.env.PORT ?? 8787)
const isProduction = process.env.NODE_ENV === 'production'
const encryptionKey = process.env.TOKEN_ENCRYPTION_KEY
const ownerEmail = process.env.OWNER_EMAIL?.trim().toLowerCase()
const ownerPasswordHash = process.env.OWNER_PASSWORD_HASH
const resendApiKey = process.env.RESEND_API_KEY
const emailFrom = process.env.EMAIL_FROM
const appBaseUrl = (process.env.APP_BASE_URL ?? 'http://localhost:5173').replace(/\/+$/, '')
const googleAuthClientId = process.env.GOOGLE_AUTH_CLIENT_ID
const googleAuthClientSecret = process.env.GOOGLE_AUTH_CLIENT_SECRET
const googleAuthRedirectUri = process.env.GOOGLE_AUTH_REDIRECT_URI ?? 'http://localhost:8787/api/auth/google/callback'
const maxUploadBytes = Number(process.env.MAX_UPLOAD_BYTES ?? 500 * 1024 * 1024)
const db = new DatabaseSync(path.join(dataDirectory, 'nimbus.sqlite'))

if (isProduction && !encryptionKey) {
  throw new Error('Production startup requires TOKEN_ENCRYPTION_KEY')
}
if (isProduction && (!resendApiKey || !emailFrom || !googleAuthClientId || !googleAuthClientSecret)) {
  throw new Error('Production startup requires Resend email and Google sign-in credentials')
}
if (isProduction && !appBaseUrl.startsWith('https://')) {
  throw new Error('Production APP_BASE_URL must use HTTPS')
}
if (encryptionKey && Buffer.from(encryptionKey, 'base64').length !== 32) {
  throw new Error('TOKEN_ENCRYPTION_KEY must be a base64-encoded 32-byte key')
}
if (ownerPasswordHash && !/^scrypt\$[a-f0-9]+\$[a-f0-9]{128}$/i.test(ownerPasswordHash)) {
  throw new Error('OWNER_PASSWORD_HASH must be a valid legacy scrypt hash')
}
if (ownerPasswordHash && !ownerEmail) {
  throw new Error('OWNER_EMAIL is required when migrating a legacy OWNER_PASSWORD_HASH')
}
if (ownerEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(ownerEmail)) {
  throw new Error('OWNER_EMAIL must be a valid email address')
}
if (Boolean(googleAuthClientId) !== Boolean(googleAuthClientSecret)) {
  throw new Error('GOOGLE_AUTH_CLIENT_ID and GOOGLE_AUTH_CLIENT_SECRET must be configured together')
}
if (!Number.isSafeInteger(maxUploadBytes) || maxUploadBytes < 1) {
  throw new Error('MAX_UPLOAD_BYTES must be a positive safe integer')
}

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    password_hash TEXT,
    email_verified_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    disabled_at INTEGER
  );
  CREATE TABLE IF NOT EXISTS authentication_accounts (
    provider TEXT NOT NULL,
    provider_subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (provider, provider_subject)
  );
  CREATE INDEX IF NOT EXISTS authentication_accounts_user_idx ON authentication_accounts(user_id);
  CREATE TABLE IF NOT EXISTS email_verification_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS google_auth_states (
    state_hash TEXT PRIMARY KEY,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS oauth_states (
    state TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT,
    token_data TEXT NOT NULL,
    storage_total INTEGER,
    storage_used INTEGER,
    storage_available INTEGER,
    last_synced_at INTEGER,
    status TEXT NOT NULL DEFAULT 'connected',
    UNIQUE(user_id, provider, provider_user_id),
    UNIQUE(user_id, id)
  );
  CREATE TABLE IF NOT EXISTS upload_batches (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL,
    UNIQUE(user_id, id)
  );
  CREATE TABLE IF NOT EXISTS upload_jobs (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    batch_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    checksum TEXT NOT NULL,
    account_id TEXT NOT NULL,
    group_name TEXT NOT NULL DEFAULT '',
    provider_file_id TEXT,
    status TEXT NOT NULL,
    bytes_transferred INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    started_at INTEGER NOT NULL,
    completed_at INTEGER,
    UNIQUE(user_id, id),
    FOREIGN KEY(user_id, batch_id) REFERENCES upload_batches(user_id, id) ON DELETE CASCADE,
    FOREIGN KEY(user_id, account_id) REFERENCES accounts(user_id, id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS media (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    job_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    checksum TEXT NOT NULL,
    provider TEXT NOT NULL,
    account_id TEXT NOT NULL,
    provider_file_id TEXT NOT NULL,
    folder TEXT NOT NULL,
    uploaded_at INTEGER NOT NULL,
    verification_status TEXT NOT NULL,
    UNIQUE(user_id, job_id),
    FOREIGN KEY(user_id, job_id) REFERENCES upload_jobs(user_id, id) ON DELETE CASCADE,
    FOREIGN KEY(user_id, batch_id) REFERENCES upload_batches(user_id, id) ON DELETE CASCADE,
    FOREIGN KEY(user_id, account_id) REFERENCES accounts(user_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS upload_jobs_batch_idx ON upload_jobs(batch_id);
  CREATE INDEX IF NOT EXISTS media_uploaded_idx ON media(uploaded_at DESC);
`)
const addColumnIfMissing = (table, column, definition) => {
  const columns = new Set(db.prepare(`PRAGMA table_info(${table})`).all().map(row => row.name))
  if (!columns.has(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`)
}
addColumnIfMissing('sessions', 'user_id', 'TEXT REFERENCES users(id) ON DELETE CASCADE')
addColumnIfMissing('sessions', 'created_at', 'INTEGER NOT NULL DEFAULT 0')
addColumnIfMissing('oauth_states', 'user_id', 'TEXT REFERENCES users(id) ON DELETE CASCADE')
addColumnIfMissing('accounts', 'user_id', 'TEXT REFERENCES users(id) ON DELETE CASCADE')
addColumnIfMissing('upload_batches', 'user_id', 'TEXT REFERENCES users(id) ON DELETE CASCADE')
addColumnIfMissing('upload_jobs', 'user_id', 'TEXT REFERENCES users(id) ON DELETE CASCADE')
addColumnIfMissing('media', 'user_id', 'TEXT REFERENCES users(id) ON DELETE CASCADE')
const uploadJobColumns = new Set(db.prepare('PRAGMA table_info(upload_jobs)').all().map(column => column.name))
if (!uploadJobColumns.has('provider_file_id')) db.exec('ALTER TABLE upload_jobs ADD COLUMN provider_file_id TEXT')
if (!uploadJobColumns.has('group_name')) db.exec("ALTER TABLE upload_jobs ADD COLUMN group_name TEXT NOT NULL DEFAULT ''")

const unassignedRows = ['accounts', 'upload_batches', 'upload_jobs', 'media'].reduce(
  (count, table) => count + db.prepare(`SELECT COUNT(*) AS count FROM ${table} WHERE user_id IS NULL`).get().count,
  0,
)
if (unassignedRows) {
  if (!ownerEmail || !ownerPasswordHash) {
    throw new Error('Existing single-owner data requires OWNER_EMAIL and OWNER_PASSWORD_HASH for safe migration; no data was reassigned.')
  }
  const now = Date.now()
  let legacyUserId = db.prepare('SELECT id FROM users WHERE email=?').get(ownerEmail)?.id
  if (!legacyUserId) {
    legacyUserId = randomBytes(16).toString('hex')
    db.prepare(`
      INSERT INTO users(id, email, full_name, password_hash, email_verified_at, created_at, updated_at)
      VALUES (?, ?, 'Owner', ?, ?, ?, ?)
    `).run(legacyUserId, ownerEmail, ownerPasswordHash, now, now, now)
  }
  for (const table of ['accounts', 'upload_batches', 'upload_jobs', 'media']) {
    db.prepare(`UPDATE ${table} SET user_id=? WHERE user_id IS NULL`).run(legacyUserId)
  }
}
db.prepare('DELETE FROM sessions WHERE user_id IS NULL').run()
db.prepare('DELETE FROM oauth_states WHERE user_id IS NULL').run()
const accountTableSql = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='accounts'").get()?.sql ?? ''
if (/\bUNIQUE\s*\(\s*provider\s*,\s*provider_user_id\s*\)/i.test(accountTableSql)) {
  db.exec('PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE')
  try {
    db.exec(`
      ALTER TABLE media RENAME TO media_legacy;
      ALTER TABLE upload_jobs RENAME TO upload_jobs_legacy;
      ALTER TABLE upload_batches RENAME TO upload_batches_legacy;
      ALTER TABLE accounts RENAME TO accounts_legacy;
      CREATE TABLE accounts (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        provider TEXT NOT NULL,
        provider_user_id TEXT NOT NULL,
        email TEXT NOT NULL,
        display_name TEXT,
        token_data TEXT NOT NULL,
        storage_total INTEGER,
        storage_used INTEGER,
        storage_available INTEGER,
        last_synced_at INTEGER,
        status TEXT NOT NULL DEFAULT 'connected',
        UNIQUE(user_id, provider, provider_user_id),
        UNIQUE(user_id, id)
      );
      CREATE TABLE upload_batches (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL,
        status TEXT NOT NULL,
        UNIQUE(user_id, id)
      );
      CREATE TABLE upload_jobs (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        batch_id TEXT NOT NULL,
        filename TEXT NOT NULL,
        mime_type TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        checksum TEXT NOT NULL,
        account_id TEXT NOT NULL,
        group_name TEXT NOT NULL DEFAULT '',
        provider_file_id TEXT,
        status TEXT NOT NULL,
        bytes_transferred INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        started_at INTEGER NOT NULL,
        completed_at INTEGER,
        UNIQUE(user_id, id),
        FOREIGN KEY(user_id, batch_id) REFERENCES upload_batches(user_id, id) ON DELETE CASCADE,
        FOREIGN KEY(user_id, account_id) REFERENCES accounts(user_id, id) ON DELETE CASCADE
      );
      CREATE TABLE media (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        job_id TEXT NOT NULL,
        batch_id TEXT NOT NULL,
        original_filename TEXT NOT NULL,
        mime_type TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        checksum TEXT NOT NULL,
        provider TEXT NOT NULL,
        account_id TEXT NOT NULL,
        provider_file_id TEXT NOT NULL,
        folder TEXT NOT NULL,
        uploaded_at INTEGER NOT NULL,
        verification_status TEXT NOT NULL,
        UNIQUE(user_id, job_id),
        FOREIGN KEY(user_id, job_id) REFERENCES upload_jobs(user_id, id) ON DELETE CASCADE,
        FOREIGN KEY(user_id, batch_id) REFERENCES upload_batches(user_id, id) ON DELETE CASCADE,
        FOREIGN KEY(user_id, account_id) REFERENCES accounts(user_id, id) ON DELETE CASCADE
      );
      INSERT INTO accounts SELECT id, user_id, provider, provider_user_id, email, display_name,
        token_data, storage_total, storage_used, storage_available, last_synced_at, status
        FROM accounts_legacy;
      INSERT INTO upload_batches SELECT id, user_id, created_at, status FROM upload_batches_legacy;
      INSERT INTO upload_jobs SELECT id, user_id, batch_id, filename, mime_type, file_size, checksum,
        account_id, group_name, provider_file_id, status, bytes_transferred, error, started_at,
        completed_at FROM upload_jobs_legacy;
      INSERT INTO media SELECT id, user_id, job_id, batch_id, original_filename, mime_type,
        file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at,
        verification_status FROM media_legacy;
      DROP TABLE media_legacy;
      DROP TABLE upload_jobs_legacy;
      DROP TABLE upload_batches_legacy;
      DROP TABLE accounts_legacy;
      CREATE INDEX upload_jobs_batch_idx ON upload_jobs(batch_id);
      CREATE INDEX media_uploaded_idx ON media(uploaded_at DESC);
      COMMIT;
    `)
  } catch (error) {
    db.exec('ROLLBACK')
    throw error
  } finally {
    db.exec('PRAGMA foreign_keys=ON')
  }
}
const foreignKeyViolations = db.prepare('PRAGMA foreign_key_check').all()
if (foreignKeyViolations.length) {
  throw new Error('Database contains inconsistent ownership relationships; startup stopped without serving requests.')
}
db.exec(`
  CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS accounts_user_idx ON accounts(user_id);
  CREATE INDEX IF NOT EXISTS upload_batches_user_idx ON upload_batches(user_id);
  CREATE INDEX IF NOT EXISTS upload_jobs_user_idx ON upload_jobs(user_id, started_at DESC);
  CREATE INDEX IF NOT EXISTS media_user_uploaded_idx ON media(user_id, uploaded_at DESC);
  CREATE UNIQUE INDEX IF NOT EXISTS media_user_checksum_idx ON media(user_id, checksum);
  CREATE TRIGGER IF NOT EXISTS accounts_owner_insert
  BEFORE INSERT ON accounts
  WHEN NEW.user_id IS NULL
  BEGIN SELECT RAISE(ABORT, 'Storage account requires an owner'); END;
  CREATE TRIGGER IF NOT EXISTS upload_batches_owner_insert
  BEFORE INSERT ON upload_batches
  WHEN NEW.user_id IS NULL
  BEGIN SELECT RAISE(ABORT, 'Upload batch requires an owner'); END;
  CREATE TRIGGER IF NOT EXISTS upload_jobs_owner_insert
  BEFORE INSERT ON upload_jobs
  WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE id=NEW.account_id AND user_id=NEW.user_id)
    OR NOT EXISTS (SELECT 1 FROM upload_batches WHERE id=NEW.batch_id AND user_id=NEW.user_id)
  BEGIN SELECT RAISE(ABORT, 'Upload job ownership mismatch'); END;
  CREATE TRIGGER IF NOT EXISTS upload_jobs_owner_update
  BEFORE UPDATE OF user_id, account_id, batch_id ON upload_jobs
  WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE id=NEW.account_id AND user_id=NEW.user_id)
    OR NOT EXISTS (SELECT 1 FROM upload_batches WHERE id=NEW.batch_id AND user_id=NEW.user_id)
  BEGIN SELECT RAISE(ABORT, 'Upload job ownership mismatch'); END;
  CREATE TRIGGER IF NOT EXISTS media_owner_insert
  BEFORE INSERT ON media
  WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE id=NEW.account_id AND user_id=NEW.user_id)
    OR NOT EXISTS (SELECT 1 FROM upload_jobs WHERE id=NEW.job_id AND user_id=NEW.user_id)
  BEGIN SELECT RAISE(ABORT, 'Media ownership mismatch'); END;
  CREATE TRIGGER IF NOT EXISTS media_owner_update
  BEFORE UPDATE OF user_id, account_id, job_id, batch_id ON media
  WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE id=NEW.account_id AND user_id=NEW.user_id)
    OR NOT EXISTS (SELECT 1 FROM upload_jobs WHERE id=NEW.job_id AND user_id=NEW.user_id)
    OR NOT EXISTS (SELECT 1 FROM upload_batches WHERE id=NEW.batch_id AND user_id=NEW.user_id)
  BEGIN SELECT RAISE(ABORT, 'Media ownership mismatch'); END;
`)

const sessionInsert = db.prepare('INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)')
const sessionFind = db.prepare('SELECT user_id, csrf_token, created_at, expires_at FROM sessions WHERE token_hash = ?')
const sessionDelete = db.prepare('DELETE FROM sessions WHERE token_hash = ?')
const accountById = db.prepare('SELECT * FROM accounts WHERE user_id = ? AND id = ?')
const accountList = db.prepare('SELECT id, provider, email, display_name, storage_total, storage_used, storage_available, last_synced_at, status FROM accounts WHERE user_id = ? ORDER BY provider, email')
const accountUpsert = db.prepare(`
  INSERT INTO accounts(id, user_id, provider, provider_user_id, email, display_name, token_data, storage_total, storage_used, storage_available, last_synced_at, status)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected')
  ON CONFLICT(user_id, provider, provider_user_id) DO UPDATE SET
    email=excluded.email, display_name=excluded.display_name, token_data=excluded.token_data,
    storage_total=excluded.storage_total, storage_used=excluded.storage_used,
    storage_available=excluded.storage_available, last_synced_at=excluded.last_synced_at, status='connected'
  WHERE accounts.user_id=excluded.user_id
`)
const tokenUpdate = db.prepare('UPDATE accounts SET token_data=? WHERE user_id=? AND id=?')
const quotaUpdate = db.prepare(`
  UPDATE accounts SET email=?, display_name=?, storage_total=?, storage_used=?, storage_available=?, last_synced_at=?, status='connected' WHERE user_id=? AND id=?
`)
const insertBatch = db.prepare('INSERT INTO upload_batches(id, user_id, created_at, status) VALUES (?, ?, ?, ?)')
const insertJob = db.prepare(`
  INSERT INTO upload_jobs(id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, group_name, provider_file_id, status, started_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'Preparing', ?)
`)
const jobById = db.prepare(`
  SELECT jobs.*, accounts.provider, accounts.email AS account_email
  FROM upload_jobs jobs JOIN accounts ON accounts.id=jobs.account_id AND accounts.user_id=jobs.user_id
  WHERE jobs.user_id=? AND jobs.id=?
`)
const updateJob = db.prepare('UPDATE upload_jobs SET status=?, bytes_transferred=?, error=?, completed_at=? WHERE user_id=? AND id=?')
const saveProviderReference = db.prepare('UPDATE upload_jobs SET provider_file_id=?, status=? WHERE user_id=? AND id=?')
db.prepare(`
  UPDATE upload_jobs SET status='Failed', error='Server restarted during this upload. Re-select the original file to retry.', completed_at=?
  WHERE status IN ('Preparing', 'Uploading', 'Verifying', 'Retrying', 'Paused')
`).run(Date.now())
db.prepare("UPDATE upload_batches SET status='Interrupted' WHERE status IN ('Preparing', 'Uploading')")
const insertMedia = db.prepare(`
  INSERT INTO media(id, user_id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'verified')
`)

const userById = db.prepare('SELECT id, email, full_name AS fullName, email_verified_at AS emailVerifiedAt, disabled_at AS disabledAt FROM users WHERE id=?')
const userByEmail = db.prepare('SELECT * FROM users WHERE email=?')
const authAccountBySubject = db.prepare('SELECT user_id FROM authentication_accounts WHERE provider=? AND provider_subject=?')
const mimeByExtension = {
  heic: 'image/heic',
  heif: 'image/heif',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  mov: 'video/quicktime',
  mp4: 'video/mp4',
}

async function validateMediaContent(filePath, filename) {
  const extension = path.extname(filename).slice(1).toLowerCase()
  const handle = await open(filePath, 'r')
  const signature = Buffer.alloc(16)
  try {
    const { bytesRead } = await handle.read(signature, 0, signature.length, 0)
    const bytes = signature.subarray(0, bytesRead)
    const valid = extension === 'jpg' || extension === 'jpeg'
      ? bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff
      : extension === 'png'
        ? bytes.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'))
        : extension === 'heic' || extension === 'heif'
          ? bytes.toString('ascii', 4, 8) === 'ftyp' && /^(hei|mif1|msf1)/.test(bytes.toString('ascii', 8, 12))
          : ['mov', 'mp4'].includes(extension) && bytes.toString('ascii', 4, 8) === 'ftyp'
    if (!valid) throw new Error(`The contents do not match the selected ${extension.toUpperCase()} media format`)
    return mimeByExtension[extension]
  } finally {
    await handle.close()
  }
}

const eventClientsByUser = new Map()

function broadcast(userId, event, data) {
  const message = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`
  for (const client of eventClientsByUser.get(userId) ?? []) {
    try { client.write(message) } catch { eventClientsByUser.get(userId)?.delete(client) }
  }
}

function toPublicAccount(row) {
  return {
    id: row.id,
    provider: row.provider,
    providerName: providers[row.provider]?.name ?? row.provider,
    email: row.email,
    displayName: row.display_name,
    storageTotal: row.storage_total,
    storageUsed: row.storage_used,
    storageAvailable: row.storage_available,
    lastSyncedAt: row.last_synced_at,
    status: row.status,
    figuresVerified: Boolean(row.last_synced_at) && row.status === 'connected',
  }
}

function publicProviders() {
  return providerSummary().map(provider => ({
    ...provider,
    configured: provider.configured && Boolean(encryptionKey),
  }))
}

function encrypt(value) {
  if (!encryptionKey) throw new Error('TOKEN_ENCRYPTION_KEY is not configured')
  const key = Buffer.from(encryptionKey, 'base64')
  if (key.length !== 32) throw new Error('TOKEN_ENCRYPTION_KEY must be a base64-encoded 32-byte key')
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()])
  return [iv.toString('base64'), cipher.getAuthTag().toString('base64'), ciphertext.toString('base64')].join('.')
}

function decrypt(value) {
  if (!encryptionKey) throw new Error('TOKEN_ENCRYPTION_KEY is not configured')
  const key = Buffer.from(encryptionKey, 'base64')
  if (key.length !== 32) throw new Error('TOKEN_ENCRYPTION_KEY must be a base64-encoded 32-byte key')
  const [iv, tag, ciphertext] = value.split('.').map(part => Buffer.from(part, 'base64'))
  const decipher = createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAuthTag(tag)
  return JSON.parse(Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString())
}

function sessionCookie(value, maxAgeSeconds) {
  const options = [`nimbus_session=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAgeSeconds}`]
  if (isProduction) options.push('Secure')
  return options.join('; ')
}

function googleStateCookie(value, maxAgeSeconds) {
  const options = [`nimbus_google_state=${value}`, 'Path=/api/auth/google/callback', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAgeSeconds}`]
  if (isProduction) options.push('Secure')
  return options.join('; ')
}

function issueSession(userId, res) {
  const rawSession = randomBytes(32).toString('base64url')
  const csrfToken = randomBytes(32).toString('base64url')
  const now = Date.now()
  const expiresAt = now + 12 * 60 * 60 * 1000
  sessionInsert.run(createHash('sha256').update(rawSession).digest('hex'), userId, csrfToken, now, expiresAt)
  res.append('Set-Cookie', sessionCookie(rawSession, 12 * 60 * 60))
  return { csrfToken, expiresAt }
}

function passwordMatches(password, passwordHash) {
  if (!passwordHash) return false
  const [algorithm, salt, expected] = passwordHash.split('$')
  if (algorithm !== 'scrypt' || !salt || !expected) return false
  const actual = scryptSync(password, salt, 64).toString('hex')
  return actual.length === expected.length && timingSafeEqual(Buffer.from(actual), Buffer.from(expected))
}

function passwordHashFor(password) {
  const salt = randomBytes(16).toString('hex')
  return `scrypt$${salt}$${scryptSync(password, salt, 64).toString('hex')}`
}

function tokenHash(token) {
  return createHash('sha256').update(token).digest('hex')
}

async function sendEmail({ to, subject, html }) {
  if (!resendApiKey || !emailFrom) {
    throw new Error('Email delivery is not configured. Set RESEND_API_KEY and EMAIL_FROM on the server.')
  }
  const resendUrl = process.env.NODE_ENV === 'test'
    ? process.env.RESEND_API_URL ?? 'https://api.resend.com/emails'
    : 'https://api.resend.com/emails'
  const response = await fetch(resendUrl, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${resendApiKey}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ from: emailFrom, to: [to], subject, html }),
    signal: AbortSignal.timeout(10_000),
  })
  if (!response.ok) throw new Error(`Email delivery failed (${response.status})`)
}

async function verifyGoogleIdToken(idToken, expectedNonce) {
  const [encodedHeader, encodedPayload, encodedSignature] = idToken.split('.')
  if (!encodedHeader || !encodedPayload || !encodedSignature) throw new Error('Google returned an invalid identity token')
  const header = JSON.parse(Buffer.from(encodedHeader, 'base64url').toString('utf8'))
  const claims = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'))
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new Error('Google identity token used an unsupported signature')
  const keysResponse = await fetch('https://www.googleapis.com/oauth2/v3/certs', { signal: AbortSignal.timeout(10_000) })
  if (!keysResponse.ok) throw new Error(`Could not load Google signing keys (${keysResponse.status})`)
  const { keys } = await keysResponse.json()
  const jwk = keys.find(key => key.kid === header.kid && key.kty === 'RSA')
  if (!jwk) throw new Error('Google identity token signing key was not found')
  const validSignature = verifySignature(
    'RSA-SHA256',
    Buffer.from(`${encodedHeader}.${encodedPayload}`),
    createPublicKey({ key: jwk, format: 'jwk' }),
    Buffer.from(encodedSignature, 'base64url'),
  )
  const now = Math.floor(Date.now() / 1000)
  const audienceValid = claims.aud === googleAuthClientId ||
    (Array.isArray(claims.aud) && claims.aud.includes(googleAuthClientId))
  if (!validSignature || !['accounts.google.com', 'https://accounts.google.com'].includes(claims.iss) ||
    !audienceValid ||
    typeof claims.sub !== 'string' || !claims.sub || claims.nonce !== expectedNonce ||
    !Number.isFinite(claims.exp) || claims.exp <= now || !Number.isFinite(claims.iat) || claims.iat > now + 60 ||
    claims.email_verified !== true || typeof claims.email !== 'string' ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(claims.email) || typeof claims.name !== 'string') {
    throw new Error('Google identity token validation failed')
  }
  return claims
}

function authenticate(req, res, next) {
  const sessionId = req.cookies?.nimbus_session
  if (!sessionId) return res.status(401).json({ error: 'Authentication required' })
  const tokenHash = createHash('sha256').update(sessionId).digest('hex')
  const session = sessionFind.get(tokenHash)
  if (!session || session.expires_at <= Date.now()) {
    sessionDelete.run(tokenHash)
    return res.status(401).json({ error: 'Session expired' })
  }
  const user = userById.get(session.user_id)
  if (!user || user.disabledAt || !user.emailVerifiedAt) {
    sessionDelete.run(tokenHash)
    return res.status(401).json({ error: 'Account unavailable' })
  }
  req.session = { tokenHash, userId: user.id, csrfToken: session.csrf_token }
  req.user = user
  next()
}

function requireCsrf(req, res, next) {
  const provided = req.get('x-csrf-token')
  if (!provided || provided.length !== req.session.csrfToken.length || !timingSafeEqual(Buffer.from(provided), Buffer.from(req.session.csrfToken))) {
    return res.status(403).json({ error: 'CSRF validation failed' })
  }
  next()
}

function reportError(error, context) {
  const message = error instanceof Error ? error.message : String(error)
  console.error(JSON.stringify({ level: 'error', at: new Date().toISOString(), context, message }))
  return message
}

function refreshBatchSummary(userId, batchId) {
  const summary = db.prepare(`
    SELECT COUNT(*) AS total,
      SUM(CASE WHEN status='Completed' THEN 1 ELSE 0 END) AS completed,
      SUM(CASE WHEN status='Failed' THEN 1 ELSE 0 END) AS failed,
      SUM(file_size) AS total_bytes,
      SUM(bytes_transferred) AS transferred_bytes
    FROM upload_jobs WHERE user_id=? AND batch_id=?
  `).get(userId, batchId)
  let status = 'Uploading'
  if (summary.total > 0 && summary.completed === summary.total) status = 'Completed'
  else if (summary.total > 0 && summary.completed + summary.failed === summary.total) {
    status = summary.completed ? 'Partial' : 'Failed'
  }
  db.prepare('UPDATE upload_batches SET status=? WHERE user_id=? AND id=?').run(status, userId, batchId)
  broadcast(userId, 'batch', {
    batchId,
    status,
    totalFiles: summary.total,
    completedFiles: summary.completed,
    failedFiles: summary.failed,
    totalBytes: summary.total_bytes,
    transferredBytes: summary.transferred_bytes,
  })
}

async function tokenForAccount(account) {
  return refreshProviderToken(account.provider, account, decrypt, encrypt, (id, value) => {
    tokenUpdate.run(value, account.user_id, id)
  })
}

async function syncAccount(userId, account) {
  const token = await tokenForAccount(account)
  const details = await getProviderAccount(account.provider, token)
  quotaUpdate.run(details.email, details.displayName, details.storageTotal, details.storageUsed, details.storageAvailable, Date.now(), userId, account.id)
  return toPublicAccount(accountById.get(userId, account.id))
}

async function syncAllAccounts(userId) {
  const accounts = accountList.all(userId).map(row => accountById.get(userId, row.id))
  const results = await Promise.all(accounts.map(async account => {
    try {
      return await syncAccount(userId, account)
    } catch (error) {
      reportError(error, `quota-sync:${account.provider}:${account.id}`)
      db.prepare('UPDATE accounts SET status=? WHERE user_id=? AND id=?').run('sync_error', userId, account.id)
      return toPublicAccount(accountById.get(userId, account.id))
    }
  }))
  broadcast(userId, 'state', { accounts: results, at: Date.now() })
  return results
}

const cookieParser = (req, _res, next) => {
  req.cookies = Object.fromEntries((req.headers.cookie ?? '').split(';').map(part => {
    const [key, ...value] = part.trim().split('=')
    return [key, decodeURIComponent(value.join('='))]
  }).filter(([key]) => key))
  next()
}

app.disable('x-powered-by')
app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? 1 : false)
app.use((req, res, next) => {
  res.setHeader('x-content-type-options', 'nosniff')
  res.setHeader('x-frame-options', 'DENY')
  res.setHeader('referrer-policy', 'no-referrer')
  res.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=()')
  res.setHeader('content-security-policy', "default-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
  next()
})
app.use(express.json({ limit: '1mb' }))
app.use(cookieParser)

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false })
const registrationLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false })
const recoveryLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false })
const googleAuthLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false })
const upload = multer({
  dest: tempDirectory,
  limits: { fileSize: maxUploadBytes, files: 1 },
})

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    emailConfigured: Boolean(resendApiKey && emailFrom),
    googleAuthConfigured: Boolean(googleAuthClientId && googleAuthClientSecret),
    encryptionConfigured: Boolean(encryptionKey),
    providers: publicProviders(),
  })
})

app.post('/api/auth/register', registrationLimiter, async (req, res) => {
  const { fullName, email: submittedEmail, password, confirmPassword } = req.body ?? {}
  const email = typeof submittedEmail === 'string' ? submittedEmail.trim().toLowerCase() : ''
  const name = typeof fullName === 'string' ? fullName.trim() : ''
  if (!name || name.length > 100 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return res.status(400).json({ error: 'Enter a valid name and email address' })
  }
  if (typeof password !== 'string' || password.length < 12 || password.length > 1024) {
    return res.status(400).json({ error: 'Password must be at least 12 characters' })
  }
  if (password !== confirmPassword) return res.status(400).json({ error: 'Passwords do not match' })
  if (!resendApiKey || !emailFrom) return res.status(503).json({ error: 'Account registration requires configured email delivery. Set RESEND_API_KEY and EMAIL_FROM on the server.' })

  const existing = userByEmail.get(email)
  let userId = existing?.id
  let createdUser = false
  if (!existing) {
    userId = randomBytes(16).toString('hex')
    const now = Date.now()
    try {
      db.prepare(`
        INSERT INTO users(id, email, full_name, password_hash, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(userId, email, name, passwordHashFor(password), now, now)
      createdUser = true
    } catch (error) {
      if (error?.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(202).json({ message: 'If that address can be registered, a verification email will arrive shortly.' })
      throw error
    }
  } else if (existing.email_verified_at || existing.disabled_at) {
    return res.status(202).json({ message: 'If that address can be registered, a verification email will arrive shortly.' })
  } else {
    db.prepare('UPDATE users SET full_name=?, password_hash=?, updated_at=? WHERE id=?')
      .run(name, passwordHashFor(password), Date.now(), userId)
  }

  const token = randomBytes(32).toString('base64url')
  const now = Date.now()
  db.prepare('DELETE FROM email_verification_tokens WHERE user_id=?').run(userId)
  db.prepare('INSERT INTO email_verification_tokens(token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
    .run(tokenHash(token), userId, now + 24 * 60 * 60 * 1000, now)
  const safeName = name.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;')
  try {
    await sendEmail({
      to: email,
      subject: 'Verify your Nimbus account',
      html: `<p>Hello ${safeName},</p><p><a href="${appBaseUrl}/?verify_email=${encodeURIComponent(token)}">Verify your email address</a></p><p>This link expires in 24 hours. If you did not request this account, you can ignore this email.</p>`,
    })
  } catch (error) {
    db.prepare('DELETE FROM email_verification_tokens WHERE user_id=?').run(userId)
    if (createdUser) db.prepare('DELETE FROM users WHERE id=? AND email_verified_at IS NULL').run(userId)
    return res.status(502).json({ error: error instanceof Error ? error.message : 'Verification email could not be sent' })
  }
  res.status(202).json({ message: 'Check your email for a verification link to finish creating your account.' })
})

app.post('/api/auth/verify-email', recoveryLimiter, (req, res) => {
  const { token } = req.body ?? {}
  if (typeof token !== 'string' || token.length > 256) return res.status(400).json({ error: 'Verification link is invalid or expired' })
  const saved = db.prepare(`
    SELECT user_id FROM email_verification_tokens WHERE token_hash=? AND expires_at>?
  `).get(tokenHash(token), Date.now())
  if (!saved) return res.status(400).json({ error: 'Verification link is invalid or expired' })
  db.prepare('UPDATE users SET email_verified_at=?, updated_at=? WHERE id=? AND disabled_at IS NULL')
    .run(Date.now(), Date.now(), saved.user_id)
  db.prepare('DELETE FROM email_verification_tokens WHERE user_id=?').run(saved.user_id)
  res.json({ message: 'Email verified. You can now sign in.' })
})

app.post('/api/auth/login', loginLimiter, (req, res) => {
  const { email: submittedEmail, password } = req.body ?? {}
  const email = typeof submittedEmail === 'string' ? submittedEmail.trim().toLowerCase() : ''
  if (!email || typeof password !== 'string' || password.length > 1024) return res.status(400).json({ error: 'Enter your email and password' })
  const user = userByEmail.get(email)
  if (!user || user.disabled_at || !passwordMatches(password, user.password_hash)) {
    return res.status(401).json({ error: 'Invalid email or password' })
  }
  if (!user.email_verified_at) return res.status(403).json({ error: 'Verify your email address before signing in' })
  res.json(issueSession(user.id, res))
})

app.post('/api/auth/password/forgot', recoveryLimiter, async (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : ''
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: 'Enter a valid email address' })
  if (!resendApiKey || !emailFrom) return res.status(503).json({ error: 'Password recovery email is not configured on the server' })
  const user = userByEmail.get(email)
  if (user && user.email_verified_at && !user.disabled_at && user.password_hash) {
    const token = randomBytes(32).toString('base64url')
    const now = Date.now()
    db.prepare('DELETE FROM password_reset_tokens WHERE user_id=?').run(user.id)
    db.prepare('INSERT INTO password_reset_tokens(token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
      .run(tokenHash(token), user.id, now + 60 * 60 * 1000, now)
    try {
      await sendEmail({
        to: user.email,
        subject: 'Reset your Nimbus password',
        html: `<p><a href="${appBaseUrl}/?reset_password=${encodeURIComponent(token)}">Choose a new password</a></p><p>This link expires in one hour. If you did not request a reset, you can ignore this email.</p>`,
      })
    } catch (error) {
      db.prepare('DELETE FROM password_reset_tokens WHERE user_id=?').run(user.id)
      return res.status(502).json({ error: error instanceof Error ? error.message : 'Password reset email could not be sent' })
    }
  }
  res.json({ message: 'If an eligible account exists, a password reset email will arrive shortly.' })
})

app.post('/api/auth/password/reset', recoveryLimiter, (req, res) => {
  const { token, password, confirmPassword } = req.body ?? {}
  if (typeof token !== 'string' || token.length > 256) return res.status(400).json({ error: 'Reset link is invalid or expired' })
  if (typeof password !== 'string' || password.length < 12 || password.length > 1024) {
    return res.status(400).json({ error: 'Password must be at least 12 characters' })
  }
  if (password !== confirmPassword) return res.status(400).json({ error: 'Passwords do not match' })
  const saved = db.prepare('SELECT user_id FROM password_reset_tokens WHERE token_hash=? AND expires_at>?')
    .get(tokenHash(token), Date.now())
  if (!saved) return res.status(400).json({ error: 'Reset link is invalid or expired' })
  const now = Date.now()
  db.prepare('UPDATE users SET password_hash=?, updated_at=? WHERE id=? AND disabled_at IS NULL')
    .run(passwordHashFor(password), now, saved.user_id)
  db.prepare('DELETE FROM password_reset_tokens WHERE user_id=?').run(saved.user_id)
  db.prepare('DELETE FROM sessions WHERE user_id=?').run(saved.user_id)
  res.json({ message: 'Password updated. Sign in with your new password.' })
})

app.get('/api/auth/google/start', googleAuthLimiter, (req, res) => {
  if (!googleAuthClientId || !googleAuthClientSecret) {
    return res.status(503).json({ error: 'Google sign-in is not configured on the server' })
  }
  const state = randomBytes(32).toString('base64url')
  const nonce = randomBytes(32).toString('base64url')
  db.prepare('DELETE FROM google_auth_states WHERE expires_at<=?').run(Date.now())
  db.prepare('INSERT INTO google_auth_states(state_hash, nonce, expires_at) VALUES (?, ?, ?)')
    .run(tokenHash(state), nonce, Date.now() + 10 * 60 * 1000)
  res.setHeader('set-cookie', googleStateCookie(state, 600))
  const url = new URL('https://accounts.google.com/o/oauth2/v2/auth')
  url.searchParams.set('client_id', googleAuthClientId)
  url.searchParams.set('redirect_uri', googleAuthRedirectUri)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('scope', 'openid email profile')
  url.searchParams.set('state', state)
  url.searchParams.set('nonce', nonce)
  res.redirect(url.toString())
})

app.get('/api/auth/google/callback', async (req, res) => {
  const { code, state, error: oauthError } = req.query
  const cookieState = req.cookies?.nimbus_google_state
  const savedState = typeof state === 'string' && cookieState === state
    ? db.prepare('SELECT nonce, expires_at FROM google_auth_states WHERE state_hash=?').get(tokenHash(state))
    : null
  if (!savedState || savedState.expires_at <= Date.now()) {
    res.setHeader('set-cookie', googleStateCookie('', 0))
    return res.redirect(`${appBaseUrl}/?auth_error=google_state`)
  }
  db.prepare('DELETE FROM google_auth_states WHERE state_hash=?').run(tokenHash(state))
  res.setHeader('set-cookie', googleStateCookie('', 0))
  if (oauthError || typeof code !== 'string') return res.redirect(`${appBaseUrl}/?auth_error=google_cancelled`)
  try {
    const response = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code,
        client_id: googleAuthClientId,
        client_secret: googleAuthClientSecret,
        redirect_uri: googleAuthRedirectUri,
        grant_type: 'authorization_code',
      }),
      signal: AbortSignal.timeout(10_000),
    })
    if (!response.ok) throw new Error(`Google token exchange failed (${response.status})`)
    const result = await response.json()
    if (typeof result.id_token !== 'string') throw new Error('Google did not return an identity token')
    const claims = await verifyGoogleIdToken(result.id_token, savedState.nonce)
    let userId = authAccountBySubject.get('google', claims.sub)?.user_id
    if (!userId) {
      if (userByEmail.get(claims.email.toLowerCase())) {
        return res.redirect(`${appBaseUrl}/?auth_error=google_account_exists`)
      }
      userId = randomBytes(16).toString('hex')
      const now = Date.now()
      db.prepare(`
        INSERT INTO users(id, email, full_name, email_verified_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(userId, claims.email.toLowerCase(), claims.name.slice(0, 100), now, now, now)
      db.prepare('INSERT INTO authentication_accounts(provider, provider_subject, user_id, created_at) VALUES (?, ?, ?, ?)')
        .run('google', claims.sub, userId, now)
    }
    const user = userById.get(userId)
    if (!user || user.disabledAt || !user.emailVerifiedAt) return res.redirect(`${appBaseUrl}/?auth_error=account_unavailable`)
    issueSession(userId, res)
    res.redirect(appBaseUrl)
  } catch (error) {
    reportError(error, 'google-auth-callback')
    res.redirect(`${appBaseUrl}/?auth_error=google_failed`)
  }
})

app.get('/api/auth/session', authenticate, (req, res) => {
  res.json({ authenticated: true, csrfToken: req.session.csrfToken, user: req.user })
})

app.post('/api/auth/logout', authenticate, requireCsrf, (req, res) => {
  sessionDelete.run(req.session.tokenHash)
  res.setHeader('set-cookie', sessionCookie('', 0))
  res.status(204).end()
})

app.get('/api/bootstrap', authenticate, (req, res) => {
  const userId = req.user.id
  const accounts = accountList.all(userId).map(toPublicAccount)
  const media = db.prepare(`
    SELECT media.id, media.original_filename AS filename, media.mime_type AS mimeType,
      media.file_size AS size, media.checksum, media.provider, media.account_id AS accountId,
      media.provider_file_id AS providerFileId, media.folder, media.uploaded_at AS uploadedAt,
      media.verification_status AS verificationStatus, accounts.email AS accountEmail
    FROM media JOIN accounts ON accounts.id=media.account_id AND accounts.user_id=media.user_id
    WHERE media.user_id=? ORDER BY media.uploaded_at DESC
  `).all(userId)
  const jobs = db.prepare(`
    SELECT jobs.id, jobs.batch_id AS batchId, jobs.filename, jobs.mime_type AS mimeType,
      jobs.file_size AS size, jobs.checksum, jobs.status, jobs.bytes_transferred AS bytesTransferred,
      jobs.error, jobs.started_at AS startedAt, jobs.completed_at AS completedAt,
      jobs.account_id AS accountId, jobs.group_name AS groupName, jobs.provider_file_id AS providerFileId,
      accounts.provider, accounts.email AS accountEmail
    FROM upload_jobs jobs JOIN accounts ON accounts.id=jobs.account_id AND accounts.user_id=jobs.user_id
    WHERE jobs.user_id=? ORDER BY jobs.started_at DESC LIMIT 500
  `).all(userId)
  res.json({ accounts, media, jobs, providers: publicProviders(), serverTime: Date.now() })
})

app.get('/api/history', authenticate, (req, res) => {
  const parsedOffset = Number(req.query.offset ?? 0)
  const offset = Number.isSafeInteger(parsedOffset) && parsedOffset >= 0 ? parsedOffset : 0
  const jobs = db.prepare(`
    SELECT jobs.id, jobs.batch_id AS batchId, jobs.filename, jobs.mime_type AS mimeType,
      jobs.file_size AS size, jobs.checksum, jobs.status, jobs.bytes_transferred AS bytesTransferred,
      jobs.error, jobs.started_at AS startedAt, jobs.completed_at AS completedAt,
      jobs.account_id AS accountId, jobs.group_name AS groupName, jobs.provider_file_id AS providerFileId,
      accounts.provider, accounts.email AS accountEmail
    FROM upload_jobs jobs JOIN accounts ON accounts.id=jobs.account_id AND accounts.user_id=jobs.user_id
    WHERE jobs.user_id=?
    ORDER BY jobs.started_at DESC LIMIT 100 OFFSET ?
  `).all(req.user.id, offset)
  const total = db.prepare('SELECT COUNT(*) AS count FROM upload_jobs WHERE user_id=?').get(req.user.id).count
  res.json({ jobs, offset, total, hasMore: offset + jobs.length < total })
})

app.get('/api/events', authenticate, (req, res) => {
  res.setHeader('content-type', 'text/event-stream')
  res.setHeader('cache-control', 'no-cache, no-transform')
  res.setHeader('connection', 'keep-alive')
  res.flushHeaders()
  res.write('retry: 3000\n\n')
  const clients = eventClientsByUser.get(req.user.id) ?? new Set()
  clients.add(res)
  eventClientsByUser.set(req.user.id, clients)
  const heartbeat = setInterval(() => {
    const session = sessionFind.get(req.session.tokenHash)
    if (!session || session.user_id !== req.user.id || session.expires_at <= Date.now()) {
      res.end()
      clients.delete(res)
      clearInterval(heartbeat)
      return
    }
    res.write(': heartbeat\n\n')
  }, 20_000)
  req.on('close', () => {
    clearInterval(heartbeat)
    clients.delete(res)
    if (!clients.size) eventClientsByUser.delete(req.user.id)
  })
})

app.post('/api/accounts/sync', authenticate, requireCsrf, async (req, res) => {
  try {
    res.json({ accounts: await syncAllAccounts(req.user.id) })
  } catch (error) {
    res.status(502).json({ error: reportError(error, 'account-sync') })
  }
})

app.post('/api/oauth/:provider/start', authenticate, requireCsrf, (req, res) => {
  const provider = req.params.provider
  if (!providers[provider]) return res.status(404).json({ error: 'Unknown storage provider' })
  if (!providerReady(provider)) return res.status(503).json({ error: `${providers[provider].name} OAuth is not configured on the server` })
  if (!encryptionKey) return res.status(503).json({ error: 'Token encryption is not configured on the server' })
  const state = randomBytes(32).toString('base64url')
  db.prepare('INSERT INTO oauth_states(state, provider, user_id, expires_at) VALUES (?, ?, ?, ?)')
    .run(state, provider, req.user.id, Date.now() + 10 * 60 * 1000)
  res.json({ authorizationUrl: makeAuthorizationUrl(provider, state) })
})

app.get('/api/oauth/:provider/callback', async (req, res) => {
  const provider = req.params.provider
  const { state, code, error: oauthError } = req.query
  const saved = typeof state === 'string' ? db.prepare('SELECT provider, user_id, expires_at FROM oauth_states WHERE state=?').get(state) : null
  if (!saved || saved.provider !== provider || saved.expires_at < Date.now()) return res.status(400).send('Storage authorization state is invalid or expired. Close this page and try again.')
  db.prepare('DELETE FROM oauth_states WHERE state=?').run(state)
  if (oauthError) return res.status(400).send('Storage provider authorization was not granted.')
  if (typeof code !== 'string' || !providers[provider]) return res.status(400).send('Storage authorization response is invalid.')
  try {
    const token = await exchangeAuthorizationCode(provider, code)
    const details = await getProviderAccount(provider, token)
    const providerUserId = provider === 'dropbox' ? token.account_id : details.email.toLowerCase()
    const accountId = randomBytes(16).toString('hex')
    const savedAccount = accountUpsert.run(
      accountId, saved.user_id, provider, providerUserId, details.email, details.displayName, encrypt(token),
      details.storageTotal, details.storageUsed, details.storageAvailable, Date.now(),
    )
    if (!savedAccount.changes) throw new Error('This storage account is already connected to another Nimbus user')
    broadcast(saved.user_id, 'state', { accounts: accountList.all(saved.user_id).map(toPublicAccount), at: Date.now() })
    res.redirect(`${appBaseUrl}/?storage_connected=1`)
  } catch (error) {
    res.status(502).send(`Could not connect ${providers[provider].name}. Check the server logs and provider app configuration.`)
    reportError(error, `oauth-callback:${provider}`)
  }
})

app.post('/api/uploads/plan', authenticate, requireCsrf, async (req, res) => {
  const userId = req.user.id
  const incoming = req.body?.files
  if (!Array.isArray(incoming) || incoming.length === 0 || incoming.length > 200) return res.status(400).json({ error: 'Select between 1 and 200 files' })
  const files = incoming.map(file => {
    if (!file || typeof file.name !== 'string' || !file.name || !Number.isSafeInteger(file.size) || file.size < 1 ||
      typeof file.mimeType !== 'string' || typeof file.checksum !== 'string' || !/^[a-f0-9]{64}$/i.test(file.checksum)) {
      throw new Error('Each file requires a filename, valid size, MIME type and SHA-256 checksum')
    }
    const name = path.basename(file.name.replaceAll('\\', '/'))
    if (!/\.(heic|heif|jpe?g|png|mov|mp4)$/i.test(name)) throw new Error(`Unsupported media format: ${name}`)
    return { clientId: String(file.clientId ?? ''), name, size: file.size, mimeType: file.mimeType, checksum: file.checksum.toLowerCase(), accountId: file.accountId }
  })
  try {
    const accounts = await syncAllAccounts(userId)
    const byId = new Map(accounts.map(account => [account.id, account]))
    const remaining = new Map(accounts.map(account => [account.id, account.storageAvailable]))
    const decisions = []
    const seenChecksums = new Set()
    for (const file of files) {
      if (seenChecksums.has(file.checksum) || db.prepare('SELECT id FROM media WHERE user_id=? AND checksum=?').get(userId, file.checksum)) {
        decisions.push({ ...file, accepted: false, error: 'This file is already in the library or selected more than once.' })
        continue
      }
      seenChecksums.add(file.checksum)
      const candidates = accounts
        .filter(account => {
          const freeNow = remaining.get(account.id)
          return account.status === 'connected' && account.figuresVerified &&
            Number.isFinite(freeNow) && freeNow >= file.size &&
            file.size <= providers[account.provider].maxFileSize &&
            file.size <= maxUploadBytes && providerReady(account.provider)
        })
        .sort((a, b) => (remaining.get(b.id) ?? 0) - (remaining.get(a.id) ?? 0))
      const chosen = file.accountId ? byId.get(file.accountId) : candidates[0]
      if (!chosen || !candidates.some(account => account.id === chosen.id)) {
        decisions.push({ ...file, accepted: false, error: 'No connected, verified account has enough available storage and provider upload capacity for this file.' })
        continue
      }
      remaining.set(chosen.id, remaining.get(chosen.id) - file.size)
      decisions.push({ ...file, accepted: true, account: chosen })
    }
    const jobs = decisions.map(file => {
      if (!file.accepted) return { clientId: file.clientId, filename: file.name, size: file.size, accepted: false, error: file.error }
      return {
        clientId: file.clientId,
        filename: file.name,
        size: file.size,
        checksum: file.checksum,
        accepted: true,
        account: { id: file.account.id, provider: file.account.provider, providerName: file.account.providerName, email: file.account.email },
      }
    })
    const groups = new Map()
    for (const job of jobs.filter(item => item.accepted)) {
      const key = job.account.id
      const group = groups.get(key) ?? { account: job.account, jobs: [], totalBytes: 0 }
      group.jobs.push(job)
      group.totalBytes += job.size
      groups.set(key, group)
    }
    res.json({ jobs, groups: [...groups.values()] })
  } catch (error) {
    res.status(400).json({ error: reportError(error, 'upload-plan') })
  }
})

app.post('/api/uploads/batches', authenticate, requireCsrf, async (req, res) => {
  const userId = req.user.id
  const incoming = req.body?.files
  if (!Array.isArray(incoming) || incoming.length === 0 || incoming.length > 200) return res.status(400).json({ error: 'Select between 1 and 200 files' })
  try {
    const accounts = await syncAllAccounts(userId)
    const available = new Map(accounts.map(account => [account.id, account]))
    const totals = new Map()
    const files = incoming.map(file => {
      if (!file || typeof file.name !== 'string' || !Number.isSafeInteger(file.size) || file.size < 1 ||
        typeof file.mimeType !== 'string' || typeof file.checksum !== 'string' || !/^[a-f0-9]{64}$/i.test(file.checksum) ||
        typeof file.accountId !== 'string') throw new Error('Invalid upload file or destination')
      const filename = path.basename(file.name.replaceAll('\\', '/'))
      if (!/\.(heic|heif|jpe?g|png|mov|mp4)$/i.test(filename)) throw new Error(`Unsupported media format: ${filename}`)
      const account = available.get(file.accountId)
      if (!account || account.status !== 'connected' || !account.figuresVerified || !providerReady(account.provider)) {
        throw new Error(`Selected account for ${file.name} is not connected and verified`)
      }
      if (file.size > providers[account.provider].maxFileSize || file.size > maxUploadBytes) {
        throw new Error(`${file.name} is larger than this server or provider allows`)
      }
      if (!Number.isFinite(account.storageAvailable) || account.storageAvailable < file.size) {
        throw new Error(`Selected account does not have enough verified space for ${file.name}`)
      }
      const used = totals.get(account.id) ?? 0
      totals.set(account.id, used + file.size)
      if (used + file.size > account.storageAvailable) throw new Error(`Selected account does not have enough remaining space for this batch`)
      if (db.prepare('SELECT id FROM media WHERE user_id=? AND checksum=?').get(userId, file.checksum.toLowerCase())) {
        throw new Error(`${file.name} is already in the library`)
      }
      return { ...file, name: filename, groupName: typeof file.groupName === 'string' ? file.groupName.slice(0, 100) : '', account, checksum: file.checksum.toLowerCase() }
    })
    const batchId = randomBytes(16).toString('hex')
    insertBatch.run(batchId, userId, Date.now(), 'Uploading')
    const jobs = files.map(file => {
      const id = randomBytes(16).toString('hex')
      insertJob.run(id, userId, batchId, file.name, file.mimeType, file.size, file.checksum, file.account.id, file.groupName, Date.now())
      return { id, batchId, filename: file.name, mimeType: file.mimeType, size: file.size, checksum: file.checksum, groupName: file.groupName, accountId: file.account.id, account: { id: file.account.id, provider: file.account.provider, providerName: file.account.providerName, email: file.account.email }, status: 'Preparing' }
    })
    broadcast(userId, 'batch', { batchId, status: 'Uploading', jobs })
    res.json({ batchId, jobs })
  } catch (error) {
    res.status(409).json({ error: reportError(error, 'upload-batch-start') })
  }
})

app.post('/api/uploads/:jobId/file', authenticate, requireCsrf, upload.single('file'), async (req, res) => {
  const userId = req.user.id
  const job = jobById.get(userId, req.params.jobId)
  if (!job) {
    if (req.file) await unlink(req.file.path).catch(() => {})
    return res.status(404).json({ error: 'Upload job not found' })
  }
  if (!req.file) return res.status(400).json({ error: 'No file was received' })
  let bytesTransferred = 0
  try {
    if (req.file.originalname !== job.filename || req.file.size !== job.file_size) throw new Error('Uploaded file does not match the planned filename and size')
    const mediaMime = await validateMediaContent(req.file.path, job.filename)
    const checksum = await new Promise((resolve, reject) => {
      const hash = createHash('sha256')
      const input = createReadStream(req.file.path)
      input.on('data', chunk => hash.update(chunk))
      input.on('error', reject)
      input.on('end', () => resolve(hash.digest('hex')))
    })
    if (checksum !== job.checksum) throw new Error('Uploaded file checksum does not match the planned file')
    if (db.prepare('SELECT id FROM media WHERE user_id=? AND checksum=?').get(userId, checksum)) throw new Error('This file is already stored in the library')
    const account = accountById.get(userId, job.account_id)
    if (!account || account.status !== 'connected') throw new Error('The selected storage account is no longer connected')
    updateJob.run('Uploading', 0, null, null, userId, job.id)
    broadcast(userId, 'job', { id: job.id, batchId: job.batch_id, status: 'Uploading', bytesTransferred: 0, fileSize: job.file_size })
    const token = await tokenForAccount(account)
    const uploadJob = { ...job, mime_type: mediaMime }
    const result = await uploadProviderFile(account.provider, token, req.file.path, uploadJob, transferred => {
      bytesTransferred = transferred
      updateJob.run('Uploading', transferred, null, null, userId, job.id)
      broadcast(userId, 'job', { id: job.id, batchId: job.batch_id, status: 'Uploading', bytesTransferred: transferred, fileSize: job.file_size })
    }, providerFileId => {
      saveProviderReference.run(providerFileId, 'Verifying', userId, job.id)
      broadcast(userId, 'job', { id: job.id, batchId: job.batch_id, status: 'Verifying', providerFileId })
    })
    if (result.fileSize !== job.file_size) throw new Error('Provider confirmed a file with a different size; it was not added to the library')
    updateJob.run('Verifying', job.file_size, null, null, userId, job.id)
    saveProviderReference.run(result.providerFileId, 'Verifying', userId, job.id)
    broadcast(userId, 'job', { id: job.id, batchId: job.batch_id, status: 'Verifying', bytesTransferred: job.file_size, fileSize: job.file_size })
    const mediaId = randomBytes(16).toString('hex')
    const uploadedAt = Date.now()
    db.exec('BEGIN')
    try {
        insertMedia.run(mediaId, userId, job.id, job.batch_id, job.filename, mediaMime, job.file_size, checksum, account.provider, account.id, result.providerFileId, result.folder, uploadedAt)
      updateJob.run('Completed', job.file_size, null, uploadedAt, userId, job.id)
      db.exec('COMMIT')
    } catch (error) {
      db.exec('ROLLBACK')
      throw error
    }
    const savedMedia = {
      id: mediaId, jobId: job.id, batchId: job.batch_id, filename: job.filename, mimeType: mediaMime,
      size: job.file_size, checksum, provider: account.provider, accountId: account.id, accountEmail: account.email,
      providerFileId: result.providerFileId, folder: result.folder, uploadedAt, verificationStatus: 'verified',
    }
    broadcast(userId, 'job', { id: job.id, batchId: job.batch_id, status: 'Completed', bytesTransferred: job.file_size, fileSize: job.file_size, completedAt: uploadedAt })
    refreshBatchSummary(userId, job.batch_id)
    broadcast(userId, 'state', { media: savedMedia, at: uploadedAt })
    res.json({ media: savedMedia, job: { id: job.id, status: 'Completed' } })
  } catch (error) {
    const message = reportError(error, `upload:${job.id}`)
    updateJob.run('Failed', bytesTransferred || job.bytes_transferred, message.slice(0, 1000), Date.now(), userId, job.id)
    broadcast(userId, 'job', { id: job.id, batchId: job.batch_id, status: 'Failed', error: message })
    refreshBatchSummary(userId, job.batch_id)
    res.status(502).json({ error: message, jobId: job.id })
  } finally {
    await unlink(req.file.path).catch(error => reportError(error, 'temporary-upload-cleanup'))
  }
})

app.get('/api/media/:id/download', authenticate, async (req, res) => {
  const media = db.prepare(`
    SELECT media.*, accounts.*
    FROM media JOIN accounts ON accounts.id=media.account_id AND accounts.user_id=media.user_id
    WHERE media.user_id=? AND media.id=?
  `).get(req.user.id, req.params.id)
  if (!media || media.verification_status !== 'verified') return res.status(404).json({ error: 'Verified file not found' })
  try {
    const token = await tokenForAccount(media)
    const response = await downloadProviderFile(media.provider, token, media.provider_file_id)
    res.setHeader('content-type', media.mime_type || 'application/octet-stream')
    res.setHeader('content-length', String(media.file_size))
    res.setHeader('content-disposition', `attachment; filename*=UTF-8''${encodeURIComponent(media.original_filename)}`)
    response.body.pipeTo(new WritableStream({
      write(chunk) { res.write(Buffer.from(chunk)) },
      close() { res.end() },
      abort(error) { res.destroy(error) },
    })).catch(error => {
      reportError(error, `download:${media.id}`)
      res.destroy(error)
    })
  } catch (error) {
    res.status(502).json({ error: reportError(error, `download:${media.id}`) })
  }
})

app.post('/api/uploads/:jobId/verify', authenticate, requireCsrf, async (req, res) => {
  const userId = req.user.id
  const job = jobById.get(userId, req.params.jobId)
  if (!job || !job.provider_file_id) return res.status(404).json({ error: 'There is no provider file reference to verify for this job' })
  try {
    const account = accountById.get(userId, job.account_id)
    if (!account) throw new Error('The original connected account record is missing')
    const token = await tokenForAccount(account)
    const providerFile = await verifyProviderFile(account.provider, token, job.provider_file_id)
    if (providerFile.fileSize !== job.file_size) throw new Error('Provider file size does not match the original upload')
    const mediaId = randomBytes(16).toString('hex')
    const uploadedAt = Date.now()
    db.exec('BEGIN')
    try {
      insertMedia.run(mediaId, userId, job.id, job.batch_id, job.filename, job.mime_type, job.file_size, job.checksum, account.provider, account.id, providerFile.providerFileId, providerFile.folder, uploadedAt)
      updateJob.run('Completed', job.file_size, null, uploadedAt, userId, job.id)
      db.exec('COMMIT')
    } catch (error) {
      db.exec('ROLLBACK')
      throw error
    }
    const savedMedia = {
      id: mediaId, jobId: job.id, batchId: job.batch_id, filename: job.filename, mimeType: job.mime_type,
      size: job.file_size, checksum: job.checksum, provider: account.provider, accountId: account.id, accountEmail: account.email,
      providerFileId: providerFile.providerFileId, folder: providerFile.folder, uploadedAt, verificationStatus: 'verified',
    }
    broadcast(userId, 'job', { id: job.id, batchId: job.batch_id, status: 'Completed', bytesTransferred: job.file_size, completedAt: uploadedAt })
    refreshBatchSummary(userId, job.batch_id)
    broadcast(userId, 'state', { media: savedMedia, at: uploadedAt })
    res.json({ media: savedMedia })
  } catch (error) {
    const message = reportError(error, `reverify-upload:${job.id}`)
    updateJob.run('Failed', job.bytes_transferred, message.slice(0, 1000), Date.now(), userId, job.id)
    refreshBatchSummary(userId, job.batch_id)
    res.status(502).json({ error: 'Provider verification did not succeed. The file remains linked to its provider reference.' })
  }
})

app.get('/api/media/:id/content', authenticate, async (req, res) => {
  const media = db.prepare(`
    SELECT media.*, accounts.*
    FROM media JOIN accounts ON accounts.id=media.account_id AND accounts.user_id=media.user_id
    WHERE media.user_id=? AND media.id=?
  `).get(req.user.id, req.params.id)
  if (!media || media.verification_status !== 'verified') return res.status(404).json({ error: 'Verified file not found' })
  try {
    const token = await tokenForAccount(media)
    const response = await downloadProviderFile(media.provider, token, media.provider_file_id)
    res.setHeader('content-type', media.mime_type || 'application/octet-stream')
    res.setHeader('content-length', String(media.file_size))
    res.setHeader('cache-control', 'private, no-store')
    response.body.pipeTo(new WritableStream({
      write(chunk) { res.write(Buffer.from(chunk)) },
      close() { res.end() },
      abort(error) { res.destroy(error) },
    })).catch(error => {
      reportError(error, `preview:${media.id}`)
      res.destroy(error)
    })
  } catch (error) {
    res.status(502).json({ error: reportError(error, `preview:${media.id}`) })
  }
})

app.use('/api', (_req, res) => res.status(404).json({ error: 'API route not found' }))

if (process.env.NODE_ENV === 'production') {
  app.use(express.static(path.join(root, 'dist'), { index: false, dotfiles: 'deny' }))
  app.get(/.*/, (req, res, next) => req.path.startsWith('/api/') ? next() : res.sendFile(path.join(root, 'dist', 'index.html')))
}

app.use((error, req, res, _next) => {
  const isTooLarge = error?.code === 'LIMIT_FILE_SIZE'
  if (req.params?.jobId) {
    const userId = req.user?.id
    const job = userId ? jobById.get(userId, req.params.jobId) : null
    if (userId) {
      updateJob.run('Failed', 0, isTooLarge ? 'File exceeds the configured server upload limit.' : 'The file transfer was interrupted before upload processing completed.', Date.now(), userId, req.params.jobId)
      broadcast(userId, 'job', { id: req.params.jobId, status: 'Failed', error: isTooLarge ? 'File exceeds the configured server upload limit.' : 'File transfer interrupted' })
      if (job?.batch_id) refreshBatchSummary(userId, job.batch_id)
    }
  }
  reportError(error, 'http-request')
  if (res.headersSent) return res.destroy()
  res.status(isTooLarge ? 413 : 400).json({ error: isTooLarge ? 'File exceeds the configured server upload limit.' : 'Request could not be processed.' })
})

app.listen(port, () => {
  console.log(`Nimbus API listening on http://localhost:${port}`)
  if (!resendApiKey || !emailFrom) console.warn('Email verification and password recovery are unavailable until Resend is configured.')
  if (!googleAuthClientId || !googleAuthClientSecret) console.warn('Google sign-in is unavailable until its OAuth client is configured.')
  if (!encryptionKey) console.warn('Provider account storage is unavailable: set TOKEN_ENCRYPTION_KEY before connecting accounts.')
})
