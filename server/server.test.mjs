import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import { createServer as createHttpServer } from 'node:http'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { randomBytes, scryptSync } from 'node:crypto'
import { spawn } from 'node:child_process'
import { after, before, test } from 'node:test'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const alicePassword = 'Test-only Alice passphrase 2026!'
const bobPassword = 'Test-only Bob passphrase 2026!'
let directory
let child
let emailServer
let baseUrl
let emailUrl
const sentEmails = []

async function unusedPort() {
  const server = createServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Could not allocate a test port')
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
  return address.port
}

async function registerAndVerify(email, password, fullName) {
  const registration = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password, confirmPassword: password, fullName }),
  })
  assert.equal(registration.status, 202)
  const message = sentEmails.at(-1)
  assert.equal(message.to[0], email)
  const token = decodeURIComponent(message.html.match(/verify_email=([^"]+)/)?.[1] ?? '')
  assert.ok(token)
  const verification = await fetch(`${baseUrl}/api/auth/verify-email`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ token }),
  })
  assert.equal(verification.status, 200)
}

async function signIn(email, password) {
  const response = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
  const body = await response.json()
  return { response, body, cookie: response.headers.get('set-cookie')?.split(';', 1)[0] }
}

before(async () => {
  directory = await mkdtemp(path.join(tmpdir(), 'nimbus-api-test-'))
  const port = await unusedPort()
  const emailPort = await unusedPort()
  baseUrl = `http://127.0.0.1:${port}`
  emailUrl = `http://127.0.0.1:${emailPort}`
  emailServer = createHttpServer((req, res) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      assert.equal(req.headers.authorization, 'Bearer test-resend-key')
      sentEmails.push(JSON.parse(body))
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ id: `test-email-${sentEmails.length}` }))
    })
  })
  emailServer.listen(emailPort, '127.0.0.1')
  await once(emailServer, 'listening')
  child = spawn(process.execPath, ['server/index.mjs'], {
    cwd: root,
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PORT: String(port),
      DATA_DIRECTORY: directory,
      RESEND_API_KEY: 'test-resend-key',
      EMAIL_FROM: 'Nimbus Test <nimbus@example.test>',
      RESEND_API_URL: emailUrl,
      APP_BASE_URL: 'http://localhost:5173',
      GOOGLE_AUTH_CLIENT_ID: '',
      GOOGLE_AUTH_CLIENT_SECRET: '',
      GOOGLE_AUTH_REDIRECT_URI: '',
      TOKEN_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
      OWNER_EMAIL: '',
      OWNER_PASSWORD_HASH: '',
      GOOGLE_CLIENT_ID: '',
      GOOGLE_CLIENT_SECRET: '',
      GOOGLE_REDIRECT_URI: '',
      MICROSOFT_CLIENT_ID: '',
      MICROSOFT_CLIENT_SECRET: '',
      MICROSOFT_REDIRECT_URI: '',
      DROPBOX_CLIENT_ID: '',
      DROPBOX_CLIENT_SECRET: '',
      DROPBOX_REDIRECT_URI: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  })

  let lastError
  for (let attempt = 0; attempt < 50; attempt++) {
    if (child.exitCode !== null || child.signalCode !== null) throw new Error(`Test API exited early: ${lastError?.message ?? 'unknown error'}`)
    try {
      const response = await fetch(`${baseUrl}/api/health`)
      if (response.ok) return
    } catch (error) {
      lastError = error
    }
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  throw new Error(`Test API did not become ready: ${lastError?.message ?? 'timeout'}`)
})

after(async () => {
  if (child && child.exitCode === null && child.signalCode === null) {
    child.kill('SIGTERM')
    await once(child, 'exit')
  }
  if (emailServer?.listening) await new Promise((resolve, reject) => emailServer.close(error => error ? reject(error) : resolve()))
  if (directory) await rm(directory, { recursive: true, force: true })
})

test('verified accounts authenticate and cannot access another tenant’s files or history', async () => {
  const health = await fetch(`${baseUrl}/api/health`).then(response => response.json())
  assert.equal(health.status, 'ok')
  assert.equal(health.emailConfigured, true)
  assert.equal(health.googleAuthConfigured, false)
  assert.equal(health.encryptionConfigured, true)
  assert.ok(health.providers.every(provider => provider.configured === false))

  assert.equal((await fetch(`${baseUrl}/api/bootstrap`)).status, 401)
  assert.equal((await fetch(`${baseUrl}/api/media/not-a-file/download`)).status, 401)
  const invalidRegistration = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'alice@example.test', password: 'short', confirmPassword: 'short', fullName: 'Alice' }),
  })
  assert.equal(invalidRegistration.status, 400)

  const unverifiedRegistration = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'unverified@example.test', password: alicePassword, confirmPassword: alicePassword, fullName: 'Unverified' }),
  })
  assert.equal(unverifiedRegistration.status, 202)
  assert.equal((await signIn('unverified@example.test', alicePassword)).response.status, 403)

  await registerAndVerify('alice@example.test', alicePassword, 'Alice Example')
  await registerAndVerify('bob@example.test', bobPassword, 'Bob Example')
  const wrongPassword = await signIn('alice@example.test', 'wrong password')
  assert.equal(wrongPassword.response.status, 401)

  const alice = await signIn('alice@example.test', alicePassword)
  assert.equal(alice.response.status, 200)
  assert.ok(alice.cookie)
  const aliceHeaders = { cookie: alice.cookie, 'x-csrf-token': alice.body.csrfToken }
  const emptyAlice = await fetch(`${baseUrl}/api/bootstrap`, { headers: aliceHeaders }).then(response => response.json())
  assert.deepEqual(emptyAlice.accounts, [])
  assert.deepEqual(emptyAlice.media, [])
  assert.deepEqual(emptyAlice.jobs, [])

  assert.equal((await fetch(`${baseUrl}/api/accounts/sync`, {
    method: 'POST',
    headers: { cookie: alice.cookie, 'x-csrf-token': 'invalid' },
  })).status, 403)
  const planResponse = await fetch(`${baseUrl}/api/uploads/plan`, {
    method: 'POST',
    headers: { ...aliceHeaders, 'content-type': 'application/json' },
    body: JSON.stringify({ files: [{ clientId: 'one', name: 'IMG_0001.JPG', size: 12, mimeType: 'image/jpeg', checksum: 'a'.repeat(64) }] }),
  })
  assert.equal(planResponse.status, 200)
  const plan = await planResponse.json()
  assert.equal(plan.jobs.length, 1)
  assert.equal(plan.jobs[0].accepted, false)

  const db = new DatabaseSync(path.join(directory, 'nimbus.sqlite'))
  const aliceId = db.prepare('SELECT id FROM users WHERE email=?').get('alice@example.test').id
  const accountId = randomBytes(16).toString('hex')
  const batchId = randomBytes(16).toString('hex')
  const jobId = randomBytes(16).toString('hex')
  const mediaId = randomBytes(16).toString('hex')
  const now = Date.now()
  db.prepare(`
    INSERT INTO accounts(id, user_id, provider, provider_user_id, email, display_name, token_data, status)
    VALUES (?, ?, 'google', 'alice-drive-sub', 'drive@example.test', 'Alice Drive', '{}', 'connected')
  `).run(accountId, aliceId)
  db.prepare('INSERT INTO upload_batches(id, user_id, created_at, status) VALUES (?, ?, ?, ?)')
    .run(batchId, aliceId, now, 'Completed')
  db.prepare(`
    INSERT INTO upload_jobs(id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, group_name, status, bytes_transferred, started_at, completed_at)
    VALUES (?, ?, ?, 'alice.jpg', 'image/jpeg', 3, ?, ?, '', 'Completed', 3, ?, ?)
  `).run(jobId, aliceId, batchId, 'a'.repeat(64), accountId, now, now)
  db.prepare(`
    INSERT INTO media(id, user_id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status)
    VALUES (?, ?, ?, ?, 'alice.jpg', 'image/jpeg', 3, ?, 'google', ?, 'provider-file', '/', ?, 'verified')
  `).run(mediaId, aliceId, jobId, batchId, 'a'.repeat(64), accountId, now)
  db.close()

  const bob = await signIn('bob@example.test', bobPassword)
  assert.equal(bob.response.status, 200)
  const bobHeaders = { cookie: bob.cookie, 'x-csrf-token': bob.body.csrfToken }
  const bobBootstrap = await fetch(`${baseUrl}/api/bootstrap`, { headers: bobHeaders }).then(response => response.json())
  assert.deepEqual(bobBootstrap.accounts, [])
  assert.deepEqual(bobBootstrap.media, [])
  assert.deepEqual(bobBootstrap.jobs, [])
  const bobHistory = await fetch(`${baseUrl}/api/history`, { headers: bobHeaders }).then(response => response.json())
  assert.equal(bobHistory.total, 0)
  assert.equal((await fetch(`${baseUrl}/api/media/${mediaId}/download`, { headers: bobHeaders })).status, 404)
  assert.equal((await fetch(`${baseUrl}/api/uploads/${jobId}/verify`, {
    method: 'POST', headers: bobHeaders,
  })).status, 404)

  const aliceBootstrap = await fetch(`${baseUrl}/api/bootstrap`, { headers: aliceHeaders }).then(response => response.json())
  assert.equal(aliceBootstrap.accounts.length, 1)
  assert.equal(aliceBootstrap.media.length, 1)
  assert.equal(aliceBootstrap.jobs.length, 1)
  const aliceHistory = await fetch(`${baseUrl}/api/history`, { headers: aliceHeaders }).then(response => response.json())
  assert.equal(aliceHistory.total, 1)

  const forgotResponse = await fetch(`${baseUrl}/api/auth/password/forgot`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'alice@example.test' }),
  })
  assert.equal(forgotResponse.status, 200)
  const resetEmail = sentEmails.at(-1)
  const resetToken = decodeURIComponent(resetEmail.html.match(/reset_password=([^"]+)/)?.[1] ?? '')
  assert.ok(resetToken)
  assert.equal((await fetch(`${baseUrl}/api/auth/password/reset`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ token: resetToken, password: 'short', confirmPassword: 'short' }),
  })).status, 400)
  const newPassword = 'Test-only Alice replacement password 2026!'
  assert.equal((await fetch(`${baseUrl}/api/auth/password/reset`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ token: resetToken, password: newPassword, confirmPassword: newPassword }),
  })).status, 200)
  assert.equal((await fetch(`${baseUrl}/api/auth/session`, { headers: { cookie: alice.cookie } })).status, 401)
  assert.equal((await signIn('alice@example.test', alicePassword)).response.status, 401)
  assert.equal((await signIn('alice@example.test', newPassword)).response.status, 200)
  assert.equal((await fetch(`${baseUrl}/api/auth/google/start`)).status, 503)
})

test('legacy migration preserves records and scopes account/checksum uniqueness per tenant', async () => {
  const legacyDirectory = await mkdtemp(path.join(tmpdir(), 'nimbus-legacy-test-'))
  const legacyPath = path.join(legacyDirectory, 'nimbus.sqlite')
  const legacyDb = new DatabaseSync(legacyPath)
  legacyDb.exec(`
    PRAGMA foreign_keys=ON;
    CREATE TABLE accounts (
      id TEXT PRIMARY KEY, provider TEXT NOT NULL, provider_user_id TEXT NOT NULL,
      email TEXT NOT NULL, display_name TEXT, token_data TEXT NOT NULL, storage_total INTEGER,
      storage_used INTEGER, storage_available INTEGER, last_synced_at INTEGER,
      status TEXT NOT NULL DEFAULT 'connected', UNIQUE(provider, provider_user_id)
    );
    CREATE TABLE upload_batches (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, status TEXT NOT NULL);
    CREATE TABLE upload_jobs (
      id TEXT PRIMARY KEY, batch_id TEXT NOT NULL REFERENCES upload_batches(id), filename TEXT NOT NULL,
      mime_type TEXT NOT NULL, file_size INTEGER NOT NULL, checksum TEXT NOT NULL,
      account_id TEXT NOT NULL REFERENCES accounts(id), group_name TEXT NOT NULL DEFAULT '',
      provider_file_id TEXT, status TEXT NOT NULL, bytes_transferred INTEGER NOT NULL DEFAULT 0,
      error TEXT, started_at INTEGER NOT NULL, completed_at INTEGER
    );
    CREATE TABLE media (
      id TEXT PRIMARY KEY, job_id TEXT NOT NULL UNIQUE REFERENCES upload_jobs(id),
      batch_id TEXT NOT NULL REFERENCES upload_batches(id), original_filename TEXT NOT NULL,
      mime_type TEXT NOT NULL, file_size INTEGER NOT NULL, checksum TEXT NOT NULL UNIQUE,
      provider TEXT NOT NULL, account_id TEXT NOT NULL REFERENCES accounts(id),
      provider_file_id TEXT NOT NULL, folder TEXT NOT NULL, uploaded_at INTEGER NOT NULL,
      verification_status TEXT NOT NULL
    );
  `)
  const now = Date.now()
  legacyDb.prepare(`
    INSERT INTO accounts(id, provider, provider_user_id, email, display_name, token_data, status)
    VALUES ('legacy-account', 'google', 'legacy-drive', 'owner@example.test', 'Owner Drive', '{}', 'connected')
  `).run()
  legacyDb.prepare('INSERT INTO upload_batches(id, created_at, status) VALUES (?, ?, ?)').run('legacy-batch', now, 'Completed')
  legacyDb.prepare(`
    INSERT INTO upload_jobs(id, batch_id, filename, mime_type, file_size, checksum, account_id, status, bytes_transferred, started_at, completed_at)
    VALUES ('legacy-job', 'legacy-batch', 'legacy.jpg', 'image/jpeg', 3, ?, 'legacy-account', 'Completed', 3, ?, ?)
  `).run('b'.repeat(64), now, now)
  legacyDb.prepare(`
    INSERT INTO media(id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status)
    VALUES ('legacy-media', 'legacy-job', 'legacy-batch', 'legacy.jpg', 'image/jpeg', 3, ?, 'google', 'legacy-account', 'provider-file', '/', ?, 'verified')
  `).run('b'.repeat(64), now)
  legacyDb.close()

  const port = await unusedPort()
  const legacyPassword = 'Test-only legacy owner passphrase 2026!'
  const salt = randomBytes(16).toString('hex')
  const passwordHash = `scrypt$${salt}$${scryptSync(legacyPassword, salt, 64).toString('hex')}`
  const legacyChild = spawn(process.execPath, ['server/index.mjs'], {
    cwd: root,
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PORT: String(port),
      DATA_DIRECTORY: legacyDirectory,
      OWNER_EMAIL: 'owner@example.test',
      OWNER_PASSWORD_HASH: passwordHash,
      TOKEN_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
      RESEND_API_KEY: '',
      EMAIL_FROM: '',
      GOOGLE_AUTH_CLIENT_ID: '',
      GOOGLE_AUTH_CLIENT_SECRET: '',
      GOOGLE_CLIENT_ID: '',
      GOOGLE_CLIENT_SECRET: '',
      GOOGLE_REDIRECT_URI: '',
      MICROSOFT_CLIENT_ID: '',
      MICROSOFT_CLIENT_SECRET: '',
      MICROSOFT_REDIRECT_URI: '',
      DROPBOX_CLIENT_ID: '',
      DROPBOX_CLIENT_SECRET: '',
      DROPBOX_REDIRECT_URI: '',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  try {
    const legacyUrl = `http://127.0.0.1:${port}`
    let ready = false
    let lastError
    for (let attempt = 0; attempt < 50; attempt++) {
      if (legacyChild.exitCode !== null || legacyChild.signalCode !== null) throw new Error('Legacy migration API exited before becoming ready')
      try {
        const response = await fetch(`${legacyUrl}/api/health`)
        if (response.ok) { ready = true; break }
      } catch (error) {
        lastError = error
      }
      await new Promise(resolve => setTimeout(resolve, 100))
    }
    assert.equal(ready, true, `Legacy migration API did not become ready: ${lastError?.message ?? 'unknown error'}`)
    const login = await fetch(`${legacyUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'owner@example.test', password: legacyPassword }),
    })
    assert.equal(login.status, 200)
    const { csrfToken } = await login.json()
    const cookie = login.headers.get('set-cookie')?.split(';', 1)[0]
    const migrated = await fetch(`${legacyUrl}/api/bootstrap`, { headers: { cookie, 'x-csrf-token': csrfToken } }).then(response => response.json())
    assert.equal(migrated.accounts.length, 1)
    assert.equal(migrated.jobs.length, 1)
    assert.equal(migrated.media[0].id, 'legacy-media')

    const db = new DatabaseSync(legacyPath)
    const anotherUserId = randomBytes(16).toString('hex')
    db.prepare(`
      INSERT INTO users(id, email, full_name, email_verified_at, created_at, updated_at)
      VALUES (?, 'second@example.test', 'Second User', ?, ?, ?)
    `).run(anotherUserId, now, now, now)
    db.prepare(`
      INSERT INTO accounts(id, user_id, provider, provider_user_id, email, token_data, status)
      VALUES ('second-account', ?, 'google', 'legacy-drive', 'second@example.test', '{}', 'connected')
    `).run(anotherUserId)
    db.prepare('INSERT INTO upload_batches(id, user_id, created_at, status) VALUES (?, ?, ?, ?)')
      .run('second-batch', anotherUserId, now, 'Completed')
    db.prepare(`
      INSERT INTO upload_jobs(id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, status, bytes_transferred, started_at, completed_at)
      VALUES ('second-job', ?, 'second-batch', 'same.jpg', 'image/jpeg', 3, ?, 'second-account', 'Completed', 3, ?, ?)
    `).run(anotherUserId, 'b'.repeat(64), now, now)
    db.prepare(`
      INSERT INTO media(id, user_id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status)
      VALUES ('second-media', ?, 'second-job', 'second-batch', 'same.jpg', 'image/jpeg', 3, ?, 'google', 'second-account', 'second-provider-file', '/', ?, 'verified')
    `).run(anotherUserId, 'b'.repeat(64), now)
    assert.equal(db.prepare('SELECT COUNT(*) AS count FROM media WHERE checksum=?').get('b'.repeat(64)).count, 2)
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [])
    db.close()
  } finally {
    if (legacyChild.exitCode === null && legacyChild.signalCode === null) {
      legacyChild.kill('SIGTERM')
      await once(legacyChild, 'exit')
    }
    await rm(legacyDirectory, { recursive: true, force: true })
  }
})
