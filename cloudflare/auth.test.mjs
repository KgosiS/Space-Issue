import assert from 'node:assert/strict'
import { randomBytes, scryptSync } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import {
  encodeBase64Url,
  hashPassword,
  randomToken,
  sha256Hex,
  verifyPassword,
} from './auth-crypto.js'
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

  first() {
    return this.database.prepare(this.sql).get(...this.values) ?? null
  }

  all() {
    return { results: this.database.prepare(this.sql).all(...this.values) }
  }

  run() {
    const result = this.database.prepare(this.sql).run(...this.values)
    return { success: true, meta: { changes: Number(result.changes) } }
  }
}

async function createEnv(options = {}) {
  const database = new DatabaseSync(':memory:')
  database.exec('PRAGMA foreign_keys=ON')
  for (const migration of migrationPaths) database.exec(await readFile(migration, 'utf8'))
  const sentEmails = []
  const env = {
    DB: {
      prepare: sql => new LocalStatement(database, sql),
      batch: statements => {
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
    APP_BASE_URL: 'https://app.example.test',
    AUTH_MODE: 'email-password',
    ...options,
  }
  if (options.withEmail !== false) {
    env.EMAIL_DELIVERY = {
      async fetch(request) {
        const message = await request.json()
        sentEmails.push(message)
        return new Response(null, { status: 202 })
      },
    }
  }
  return { env, database, sentEmails }
}

function request(path, { method = 'GET', body, cookie, csrf, ip = '198.51.100.10' } = {}) {
  const headers = { 'cf-connecting-ip': ip }
  if (body !== undefined) headers['content-type'] = 'application/json'
  if (cookie) headers.cookie = cookie
  if (csrf) headers['x-csrf-token'] = csrf
  return new Request(`https://app.example.test${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

function tokenFromEmail(message, queryKey) {
  const link = message.html.match(new RegExp(`${queryKey}=([^"&]+)`))?.[1]
  return link ? decodeURIComponent(link) : ''
}

function sessionCookie(response) {
  return response.headers.get('set-cookie')?.split(';', 1)[0] ?? ''
}

async function registerAndVerify(env, sentEmails, email = 'user@example.test', password = 'Secure test password 2026!') {
  const registration = await worker.fetch(request('/api/auth/register', {
    method: 'POST',
    body: { fullName: 'Test User', email, password, confirmPassword: password },
  }), env)
  assert.equal(registration.status, 202)
  const verificationToken = tokenFromEmail(sentEmails.at(-1), 'verify_email')
  assert.ok(verificationToken)
  const verification = await worker.fetch(request('/api/auth/verify-email', {
    method: 'POST',
    body: { token: verificationToken },
  }), env)
  assert.equal(verification.status, 200)
}

test('password hashing verifies new PBKDF2 and existing scrypt hashes', async () => {
  const password = 'Long test-only password 2026!'
  const currentHash = await hashPassword(password)
  assert.match(currentHash, /^pbkdf2-sha256\$600000\$/)
  assert.equal((await verifyPassword(password, currentHash)).valid, true)
  assert.equal((await verifyPassword('incorrect password', currentHash)).valid, false)
  assert.equal((await verifyPassword(password, 'malformed')).valid, false)

  const salt = randomBytes(16).toString('hex')
  const legacyHash = `scrypt$${salt}$${scryptSync(password, salt, 64).toString('hex')}`
  assert.deepEqual(await verifyPassword(password, legacyHash), { valid: true, needsUpgrade: true })
  assert.equal((await verifyPassword('incorrect password', legacyHash)).valid, false)
})

test('registration verifies email, login rejects incorrect credentials, and duplicate accounts are not created', async t => {
  const { env, database, sentEmails } = await createEnv()
  t.after(() => database.close())

  const password = 'Secure test password 2026!'
  await registerAndVerify(env, sentEmails, 'user@example.test', password)

  const wrongPassword = await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'user@example.test', password: 'wrong password' },
  }), env)
  assert.equal(wrongPassword.status, 401)

  const login = await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'USER@example.test', password },
  }), env)
  assert.equal(login.status, 200)
  assert.ok(sessionCookie(login))
  assert.ok((await login.json()).csrfToken)

  const duplicate = await worker.fetch(request('/api/auth/register', {
    method: 'POST',
    body: { fullName: 'Changed Name', email: 'user@example.test', password, confirmPassword: password },
  }), env)
  assert.equal(duplicate.status, 202)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 1)
  assert.equal(sentEmails.length, 1)
})

test('email registration and recovery fail honestly when no delivery service is configured', async t => {
  const { env, database } = await createEnv({ withEmail: false })
  t.after(() => database.close())

  const health = await worker.fetch(request('/api/health'), env).then(response => response.json())
  assert.equal(health.emailConfigured, false)
  const registration = await worker.fetch(request('/api/auth/register', {
    method: 'POST',
    body: {
      fullName: 'No Delivery',
      email: 'no-delivery@example.test',
      password: 'Secure test password 2026!',
      confirmPassword: 'Secure test password 2026!',
    },
  }), env)
  assert.equal(registration.status, 503)
  assert.match((await registration.json()).error, /no account was created/)
  const recovery = await worker.fetch(request('/api/auth/password/forgot', {
    method: 'POST',
    body: { email: 'no-delivery@example.test' },
  }), env)
  assert.equal(recovery.status, 503)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 0)
})

test('password recovery uses a one-time email token and revokes existing sessions', async t => {
  const { env, database, sentEmails } = await createEnv()
  t.after(() => database.close())
  const oldPassword = 'Secure test password 2026!'
  await registerAndVerify(env, sentEmails, 'recovery@example.test', oldPassword)
  const login = await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'recovery@example.test', password: oldPassword },
  }), env)
  const cookie = sessionCookie(login)

  const forgot = await worker.fetch(request('/api/auth/password/forgot', {
    method: 'POST',
    body: { email: 'recovery@example.test' },
  }), env)
  assert.equal(forgot.status, 200)
  const resetToken = tokenFromEmail(sentEmails.at(-1), 'reset_password')
  assert.ok(resetToken)
  const newPassword = 'Replacement secure password 2026!'
  const reset = await worker.fetch(request('/api/auth/password/reset', {
    method: 'POST',
    body: { token: resetToken, password: newPassword, confirmPassword: newPassword },
  }), env)
  assert.equal(reset.status, 200)
  assert.equal((await worker.fetch(request('/api/auth/session', { cookie }), env)).status, 401)
  assert.equal((await worker.fetch(request('/api/auth/password/reset', {
    method: 'POST',
    body: { token: resetToken, password: newPassword, confirmPassword: newPassword },
  }), env)).status, 400)
  assert.equal((await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'recovery@example.test', password: oldPassword },
  }), env)).status, 401)
  assert.equal((await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'recovery@example.test', password: newPassword },
  }), env)).status, 200)
})

test('one-time recovery codes reset passwords without email and revoke all sessions', async t => {
  const { env, database, sentEmails } = await createEnv()
  t.after(() => database.close())
  const oldPassword = 'Secure test password 2026!'
  await registerAndVerify(env, sentEmails, 'code-recovery@example.test', oldPassword)
  const login = await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'code-recovery@example.test', password: oldPassword },
  }), env)
  const cookie = sessionCookie(login)
  const loginBody = await login.json()

  const created = await worker.fetch(request('/api/auth/recovery-codes', {
    method: 'POST',
    cookie,
    csrf: loginBody.csrfToken,
  }), env)
  assert.equal(created.status, 200)
  const { codes } = await created.json()
  assert.equal(codes.length, 10)
  assert.equal(new Set(codes).size, 10)
  const stored = database.prepare('SELECT code_hash FROM password_recovery_codes').all()
  assert.equal(stored.length, 10)
  assert.equal(stored.some(row => codes.includes(row.code_hash)), false)
  database.prepare('UPDATE password_recovery_codes SET expires_at=? WHERE code_hash=?')
    .run(Date.now() - 1, await sha256Hex(codes[1]))
  const expiredCode = await worker.fetch(request('/api/auth/password/recover', {
    method: 'POST',
    body: { code: codes[1], password: oldPassword, confirmPassword: oldPassword },
  }), env)
  assert.equal(expiredCode.status, 400)

  const newPassword = 'Another secure password 2026!'
  const concurrentAttempts = await Promise.all([0, 1].map(() => worker.fetch(request('/api/auth/password/recover', {
    method: 'POST',
    body: { code: codes[0], password: newPassword, confirmPassword: newPassword },
  }), env)))
  assert.deepEqual(concurrentAttempts.map(response => response.status).sort(), [200, 400])
  assert.equal((await worker.fetch(request('/api/auth/session', { cookie }), env)).status, 401)
  assert.equal((await worker.fetch(request('/api/auth/password/recover', {
    method: 'POST',
    body: { code: codes[0], password: newPassword, confirmPassword: newPassword },
  }), env)).status, 400)
  assert.equal((await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'code-recovery@example.test', password: newPassword },
  }), env)).status, 200)
})

test('account export omits credentials and is scoped to the authenticated tenant', async t => {
  const { env, database, sentEmails } = await createEnv()
  t.after(() => database.close())
  await registerAndVerify(env, sentEmails, 'export@example.test')
  const login = await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'export@example.test', password: 'Secure test password 2026!' },
  }), env)
  const cookie = sessionCookie(login)
  const userA = database.prepare('SELECT id FROM users WHERE email=?').get('export@example.test').id
  database.prepare(`
    INSERT INTO users(id, email, full_name, email_verified_at, created_at, updated_at)
    VALUES ('other-tenant', 'other@example.test', 'Other Tenant', ?, ?, ?)
  `).run(Date.now(), Date.now(), Date.now())
  database.prepare(`
    INSERT INTO accounts(id, user_id, provider, provider_user_id, email, token_data)
    VALUES ('owned-account', ?, 'google', 'provider-a', 'drive@example.test', 'private-encrypted-token'),
           ('other-account', 'other-tenant', 'dropbox', 'provider-b', 'other@example.test', 'other-private-token')
  `).run(userA)
  database.prepare(`
    INSERT INTO upload_batches(id, user_id, created_at, status)
    VALUES ('owned-batch', ?, ?, 'Uploading')
  `).run(userA, Date.now())
  database.prepare(`
    INSERT INTO upload_jobs(id, user_id, batch_id, filename, mime_type, file_size, checksum,
      account_id, status, started_at, session_data, session_expires_at)
    VALUES ('owned-job', ?, 'owned-batch', 'owned.jpg', 'image/jpeg', 1, ?, 'owned-account',
      'Completed', ?, NULL, NULL),
      ('active-job', ?, 'owned-batch', 'active.jpg', 'image/jpeg', 1, ?, 'owned-account',
      'Uploading', ?, 'PREAUTHENTICATED-SESSION-URL', ?)
  `).run(userA, 'a'.repeat(64), Date.now(), userA, 'b'.repeat(64), Date.now(), Date.now() + 60_000)
  database.prepare(`
    INSERT INTO media(id, user_id, job_id, batch_id, original_filename, mime_type, file_size,
      checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status)
    VALUES ('owned-media', ?, 'owned-job', 'owned-batch', 'owned.jpg', 'image/jpeg', 1, ?,
      'google', 'owned-account', 'provider-file-id', '/', ?, 'verified')
  `).run(userA, 'a'.repeat(64), Date.now())

  const response = await worker.fetch(request('/api/account/export', { cookie }), env)
  assert.equal(response.status, 200)
  assert.match(response.headers.get('content-disposition'), /tlotlang-account-export\.ndjson/)
  const content = await response.text()
  const rows = content.trim().split('\n').map(line => JSON.parse(line))
  assert.ok(rows.some(row => row.type === 'user' && row.data.email === 'export@example.test'))
  assert.ok(rows.some(row => row.type === 'storageAccount' && row.data.id === 'owned-account'))
  assert.ok(rows.some(row => row.type === 'media' && row.data.id === 'owned-media'))
  assert.ok(rows.some(row => row.type === 'uploadJob' && row.data.id === 'active-job'))
  assert.equal(content.includes('other-tenant'), false)
  assert.equal(content.includes('private-encrypted-token'), false)
  assert.equal(content.includes('other-private-token'), false)
  assert.equal(content.includes('password_hash'), false)
  assert.equal(content.includes('session_data'), false)
  assert.equal(content.includes('PREAUTHENTICATED-SESSION-URL'), false)
})

test('account deletion requires a recent session and exact email confirmation', async t => {
  const { env, database, sentEmails } = await createEnv()
  t.after(() => database.close())
  await registerAndVerify(env, sentEmails, 'delete@example.test')
  const login = await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'delete@example.test', password: 'Secure test password 2026!' },
  }), env)
  const cookie = sessionCookie(login)
  const csrf = (await login.json()).csrfToken
  const rawToken = cookie.split('=', 2)[1]
  const tokenHash = await sha256Hex(rawToken)
  const userId = database.prepare('SELECT id FROM users WHERE email=?').get('delete@example.test').id
  database.prepare(`
    INSERT INTO accounts(id, user_id, provider, provider_user_id, email, token_data)
    VALUES ('account-to-delete', ?, 'google', 'provider-x', 'drive@example.test', 'encrypted-token')
  `).run(userId)
  const missingCsrf = await worker.fetch(request('/api/account', {
    method: 'DELETE', cookie, body: { confirmEmail: 'delete@example.test' },
  }), env)
  assert.equal(missingCsrf.status, 403)
  database.prepare('UPDATE sessions SET created_at=? WHERE token_hash=?')
    .run(Date.now() - 11 * 60 * 1000, tokenHash)

  const stale = await worker.fetch(request('/api/account', {
    method: 'DELETE', cookie, csrf, body: { confirmEmail: 'delete@example.test' },
  }), env)
  assert.equal(stale.status, 403)
  database.prepare('UPDATE sessions SET created_at=? WHERE token_hash=?').run(Date.now(), tokenHash)
  const wrongEmail = await worker.fetch(request('/api/account', {
    method: 'DELETE', cookie, csrf, body: { confirmEmail: 'wrong@example.test' },
  }), env)
  assert.equal(wrongEmail.status, 400)

  const removed = await worker.fetch(request('/api/account', {
    method: 'DELETE', cookie, csrf, body: { confirmEmail: 'delete@example.test' },
  }), env)
  assert.equal(removed.status, 204)
  assert.match(removed.headers.get('set-cookie'), /Max-Age=0/)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users WHERE id=?').get(userId).count, 0)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM accounts WHERE id=?').get('account-to-delete').count, 0)
})

test('Google SSO validates state, nonce and signed identity before creating a session', async t => {
  const { env, database } = await createEnv({
    GOOGLE_AUTH_CLIENT_ID: 'test-google-client',
    GOOGLE_AUTH_CLIENT_SECRET: 'test-google-secret',
    GOOGLE_AUTH_REDIRECT_URI: 'https://app.example.test/api/auth/google/callback',
    BETA_EMAIL_ALLOWLIST: 'ramatlotlogalaletsang@gmail.com,sebakokgosi@gmail.com',
  })
  t.after(() => database.close())

  const keyPair = await crypto.subtle.generateKey({
    name: 'RSASSA-PKCS1-v1_5',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256',
  }, true, ['sign', 'verify'])
  const publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey)
  publicJwk.kid = 'test-key'
  const start = await worker.fetch(request('/api/auth/google/start'), env)
  assert.equal(start.status, 302)
  const stateCookieHeader = start.headers.get('set-cookie').split(';', 1)[0]
  const authorization = new URL(start.headers.get('location'))
  const state = authorization.searchParams.get('state')
  const nonce = authorization.searchParams.get('nonce')
  assert.ok(state)
  assert.ok(nonce)
  assert.match(start.headers.get('set-cookie'), /HttpOnly/)
  assert.match(start.headers.get('set-cookie'), /Secure/)

  let fetchCount = 0
  let activeNonce = nonce
  let activeClaims = {}
  let activeSigningKey = keyPair.privateKey
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (input, init) => {
    fetchCount++
    const target = String(input)
    if (target === 'https://oauth2.googleapis.com/token') {
      assert.match(String(init.body), /grant_type=authorization_code/)
      return Response.json({
        id_token: await createIdToken(keyPair.privateKey, activeNonce, activeClaims, activeSigningKey),
      })
    }
    if (target === 'https://www.googleapis.com/oauth2/v3/certs') {
      return Response.json({ keys: [publicJwk] })
    }
    throw new Error('Unexpected mocked fetch target')
  }
  try {
    const invalid = await worker.fetch(request(`/api/auth/google/callback?code=bad&state=wrong`, {
      cookie: stateCookieHeader,
    }), env)
    assert.equal(invalid.status, 302)
    assert.equal(new URL(invalid.headers.get('location')).searchParams.get('auth_error'), 'google_state')
    assert.equal(fetchCount, 0)

    const callback = await worker.fetch(request(`/api/auth/google/callback?code=valid-code&state=${encodeURIComponent(state)}`, {
      cookie: stateCookieHeader,
    }), env)
    assert.equal(callback.status, 302)
    assert.equal(callback.headers.get('location'), 'https://app.example.test/')
    assert.match(callback.headers.get('set-cookie'), /nimbus_session=/)
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 1)
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM authentication_accounts WHERE provider=?').get('google').count, 1)
    const cookie = callback.headers.getSetCookie().find(value => value.startsWith('nimbus_session='))?.split(';', 1)[0]
    assert.ok(cookie)
    const session = await worker.fetch(request('/api/auth/session', { cookie }), env)
    const body = await session.json()
    assert.equal(session.status, 200)
    assert.equal(body.user.email, 'ramatlotlogalaletsang@gmail.com')
    assert.equal('password_hash' in body.user, false)

    const secondAllowedStart = await worker.fetch(request('/api/auth/google/start'), env)
    const secondAllowedCookie = secondAllowedStart.headers.get('set-cookie').split(';', 1)[0]
    const secondAllowedAuthorization = new URL(secondAllowedStart.headers.get('location'))
    const secondAllowedState = secondAllowedAuthorization.searchParams.get('state')
    activeNonce = secondAllowedAuthorization.searchParams.get('nonce')
    activeClaims = { email: 'sebakokgosi@gmail.com', sub: 'google-subject-2' }
    const secondAllowed = await worker.fetch(request(
      `/api/auth/google/callback?code=valid-code&state=${encodeURIComponent(secondAllowedState)}`,
      { cookie: secondAllowedCookie },
    ), env)
    assert.match(secondAllowed.headers.get('set-cookie'), /nimbus_session=/)
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 2)

    const deniedStart = await worker.fetch(request('/api/auth/google/start'), env)
    const deniedCookie = deniedStart.headers.get('set-cookie').split(';', 1)[0]
    const deniedAuthorization = new URL(deniedStart.headers.get('location'))
    const deniedState = deniedAuthorization.searchParams.get('state')
    activeNonce = deniedAuthorization.searchParams.get('nonce')
    activeClaims = { email: 'not-approved@example.test', sub: 'google-subject-denied' }
    const denied = await worker.fetch(request(
      `/api/auth/google/callback?code=valid-code&state=${encodeURIComponent(deniedState)}`,
      { cookie: deniedCookie },
    ), env)
    assert.equal(new URL(denied.headers.get('location')).searchParams.get('auth_error'), 'beta_not_invited')
    assert.equal(denied.headers.getSetCookie().some(value => value.startsWith('nimbus_session=')), false)
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 2)
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM sessions').get().count, 2)

    const unverifiedStart = await worker.fetch(request('/api/auth/google/start'), env)
    const unverifiedCookie = unverifiedStart.headers.get('set-cookie').split(';', 1)[0]
    const unverifiedAuthorization = new URL(unverifiedStart.headers.get('location'))
    const unverifiedState = unverifiedAuthorization.searchParams.get('state')
    activeNonce = unverifiedAuthorization.searchParams.get('nonce')
    activeClaims = { email: 'sebakokgosi@gmail.com', email_verified: false, sub: 'google-subject-unverified' }
    const unverified = await worker.fetch(request(
      `/api/auth/google/callback?code=valid-code&state=${encodeURIComponent(unverifiedState)}`,
      { cookie: unverifiedCookie },
    ), env)
    assert.equal(new URL(unverified.headers.get('location')).searchParams.get('auth_error'), 'google_failed')
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 2)
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM sessions').get().count, 2)

    const wrongKeyPair = await crypto.subtle.generateKey({
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    }, true, ['sign', 'verify'])
    const invalidIdentities = [
      { iss: 'https://attacker.example.test' },
      { aud: 'another-google-client' },
      { exp: Math.floor(Date.now() / 1000) - 1 },
      { nonce: 'wrong-nonce' },
      { email_verified: false },
    ]
    for (const [index, claims] of invalidIdentities.entries()) {
      const invalidStart = await worker.fetch(request('/api/auth/google/start'), env)
      const invalidCookie = invalidStart.headers.get('set-cookie').split(';', 1)[0]
      const invalidAuthorization = new URL(invalidStart.headers.get('location'))
      const invalidState = invalidAuthorization.searchParams.get('state')
      activeNonce = invalidAuthorization.searchParams.get('nonce')
      activeClaims = { email: 'ramatlotlogalaletsang@gmail.com', sub: `invalid-google-sub-${index}`, ...claims }
      activeSigningKey = keyPair.privateKey
      const invalidIdentity = await worker.fetch(request(
        `/api/auth/google/callback?code=valid-code&state=${encodeURIComponent(invalidState)}`,
        { cookie: invalidCookie },
      ), env)
      assert.equal(new URL(invalidIdentity.headers.get('location')).searchParams.get('auth_error'), 'google_failed')
      assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 2)
      assert.equal(database.prepare('SELECT COUNT(*) AS count FROM sessions').get().count, 2)
    }

    const badSignatureStart = await worker.fetch(request('/api/auth/google/start'), env)
    const badSignatureCookie = badSignatureStart.headers.get('set-cookie').split(';', 1)[0]
    const badSignatureAuthorization = new URL(badSignatureStart.headers.get('location'))
    const badSignatureState = badSignatureAuthorization.searchParams.get('state')
    activeNonce = badSignatureAuthorization.searchParams.get('nonce')
    activeClaims = { email: 'ramatlotlogalaletsang@gmail.com', sub: 'invalid-google-signature' }
    activeSigningKey = wrongKeyPair.privateKey
    const badSignature = await worker.fetch(request(
      `/api/auth/google/callback?code=valid-code&state=${encodeURIComponent(badSignatureState)}`,
      { cookie: badSignatureCookie },
    ), env)
    assert.equal(new URL(badSignature.headers.get('location')).searchParams.get('auth_error'), 'google_failed')
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 2)
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM sessions').get().count, 2)
  } finally {
    globalThis.fetch = originalFetch
  }
})

test('Google beta sign-in fails closed when the exact allowlist or callback origin is invalid', async t => {
  const { env, database } = await createEnv({
    AUTH_MODE: 'google-only-beta',
    GOOGLE_AUTH_CLIENT_ID: 'test-google-client',
    GOOGLE_AUTH_CLIENT_SECRET: 'test-google-secret',
    GOOGLE_AUTH_REDIRECT_URI: 'https://app.example.test/api/auth/google/callback',
    BETA_EMAIL_ALLOWLIST: 'ramatlotlogalaletsang@gmail.com,other@example.test',
  })
  t.after(() => database.close())

  const wrongAllowlist = await worker.fetch(request('/api/auth/google/start'), env)
  assert.equal(wrongAllowlist.status, 503)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM google_auth_states').get().count, 0)

  env.BETA_EMAIL_ALLOWLIST = 'ramatlotlogalaletsang@gmail.com,sebakokgosi@gmail.com'
  env.GOOGLE_AUTH_REDIRECT_URI = 'https://other.example.test/api/auth/google/callback'
  const wrongCallback = await worker.fetch(request('/api/auth/google/start'), env)
  assert.equal(wrongCallback.status, 503)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM google_auth_states').get().count, 0)
})

test('password-based endpoints are disabled by default without executing password operations', async t => {
  const { env, database } = await createEnv()
  t.after(() => database.close())
  delete env.AUTH_MODE

  for (const pathname of [
    '/api/auth/register',
    '/api/auth/verify-email',
    '/api/auth/login',
    '/api/auth/password/forgot',
    '/api/auth/password/reset',
    '/api/auth/password/recover',
    '/api/auth/recovery-codes',
  ]) {
    const response = await worker.fetch(request(pathname, { method: 'POST' }), env)
    assert.equal(response.status, 403, pathname)
    assert.match((await response.json()).error, /disabled during the invite-only Google beta/i)
  }

  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM users').get().count, 0)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM auth_rate_limits').get().count, 0)
})

async function createIdToken(privateKey, nonce, overrides = {}, signingKey = privateKey) {
  const header = encodeBase64Url(new TextEncoder().encode(JSON.stringify({ alg: 'RS256', kid: 'test-key' })))
  const payload = encodeBase64Url(new TextEncoder().encode(JSON.stringify({
    aud: 'test-google-client',
    exp: Math.floor(Date.now() / 1000) + 600,
    iat: Math.floor(Date.now() / 1000),
    iss: 'https://accounts.google.com',
    nonce,
    sub: 'google-subject-1',
    email: 'ramatlotlogalaletsang@gmail.com',
    email_verified: true,
    name: 'Google User',
    ...overrides,
  })))
  const signingInput = `${header}.${payload}`
  const signature = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    signingKey,
    new TextEncoder().encode(signingInput),
  )
  return `${signingInput}.${encodeBase64Url(new Uint8Array(signature))}`
}

test('session creation, CSRF rejection, logout and session expiry', async t => {
  const { env, database, sentEmails } = await createEnv()
  t.after(() => database.close())
  await registerAndVerify(env, sentEmails)

  const login = await worker.fetch(request('/api/auth/login', {
    method: 'POST',
    body: { email: 'user@example.test', password: 'Secure test password 2026!' },
  }), env)
  const cookie = sessionCookie(login)
  const loginBody = await login.json()
  const session = await worker.fetch(request('/api/auth/session', { cookie }), env)
  assert.equal(session.status, 200)
  assert.equal((await session.json()).csrfToken, loginBody.csrfToken)

  const rejectedLogout = await worker.fetch(request('/api/auth/logout', { method: 'POST', cookie }), env)
  assert.equal(rejectedLogout.status, 403)
  const logout = await worker.fetch(request('/api/auth/logout', {
    method: 'POST',
    cookie,
    csrf: loginBody.csrfToken,
  }), env)
  assert.equal(logout.status, 204)
  assert.match(logout.headers.get('set-cookie'), /Max-Age=0/)
  assert.equal((await worker.fetch(request('/api/auth/session', { cookie }), env)).status, 401)

  const userId = database.prepare('SELECT id FROM users WHERE email=?').get('user@example.test').id
  const expiredRawToken = 'expired-session-token'
  const expiredHash = await sha256Hex(expiredRawToken)
  database.prepare(`
    INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)
  `).run(expiredHash, userId, 'csrf-expired', Date.now() - 20_000, Date.now() - 10_000)
  assert.equal((await worker.fetch(request('/api/auth/session', {
    cookie: `nimbus_session=${expiredRawToken}`,
  }), env)).status, 401)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM sessions WHERE token_hash=?').get(expiredHash).count, 0)
})

test('protected bootstrap and history queries isolate every tenant', async t => {
  const { env, database } = await createEnv()
  t.after(() => database.close())
  const now = Date.now()
  const userA = 'tenant-a'
  const userB = 'tenant-b'
  database.prepare(`
    INSERT INTO users(id, email, full_name, email_verified_at, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?)
  `).run(userA, 'a@example.test', 'Tenant A', now, now, now, userB, 'b@example.test', 'Tenant B', now, now, now)
  database.prepare(`
    INSERT INTO accounts(id, user_id, provider, provider_user_id, email, token_data)
    VALUES ('account-a', ?, 'google', 'provider-a', 'a-drive@example.test', 'encrypted-a'),
           ('account-b', ?, 'google', 'provider-b', 'b-drive@example.test', 'encrypted-b')
  `).run(userA, userB)
  database.prepare(`
    INSERT INTO upload_batches(id, user_id, created_at, status)
    VALUES ('batch-a', ?, ?, 'Completed'), ('batch-b', ?, ?, 'Completed')
  `).run(userA, now, userB, now)
  database.prepare(`
    INSERT INTO upload_jobs(id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id, status, started_at)
    VALUES ('job-a', ?, 'batch-a', 'a.jpg', 'image/jpeg', 1, ?, 'account-a', 'Completed', ?),
           ('job-b', ?, 'batch-b', 'b.jpg', 'image/jpeg', 1, ?, 'account-b', 'Completed', ?)
  `).run(userA, 'a'.repeat(64), now, userB, 'b'.repeat(64), now)
  database.prepare(`
    INSERT INTO media(id, user_id, job_id, batch_id, original_filename, mime_type, file_size, checksum, provider, account_id, provider_file_id, folder, uploaded_at, verification_status)
    VALUES ('media-a', ?, 'job-a', 'batch-a', 'a.jpg', 'image/jpeg', 1, ?, 'google', 'account-a', 'remote-a', '/', ?, 'verified'),
           ('media-b', ?, 'job-b', 'batch-b', 'b.jpg', 'image/jpeg', 1, ?, 'google', 'account-b', 'remote-b', '/', ?, 'verified')
  `).run(userA, 'a'.repeat(64), now, userB, 'b'.repeat(64), now)

  const tokenA = randomToken()
  const tokenB = randomToken()
  const csrfA = randomToken()
  const csrfB = randomToken()
  for (const [userId, token, csrf] of [[userA, tokenA, csrfA], [userB, tokenB, csrfB]]) {
    database.prepare(`
      INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)
    `).run(await sha256Hex(token), userId, csrf, now, now + 60_000)
  }

  const bootstrap = await worker.fetch(request('/api/bootstrap', { cookie: `nimbus_session=${tokenA}` }), env)
  const data = await bootstrap.json()
  assert.equal(bootstrap.status, 200)
  assert.deepEqual(data.accounts.map(account => account.id), ['account-a'])
  assert.deepEqual(data.media.map(media => media.id), ['media-a'])
  assert.deepEqual(data.jobs.map(job => job.id), ['job-a'])
  assert.equal(JSON.stringify(data).includes('encrypted-a'), false)
  assert.equal(JSON.stringify(data).includes('encrypted-b'), false)

  const history = await worker.fetch(request('/api/history', { cookie: `nimbus_session=${tokenA}` }), env)
  const historyData = await history.json()
  assert.equal(historyData.total, 1)
  assert.deepEqual(historyData.jobs.map(job => job.id), ['job-a'])
  assert.equal((await worker.fetch(request('/api/bootstrap'), env)).status, 401)
})
