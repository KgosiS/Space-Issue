import assert from 'node:assert/strict'
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { sha256Hex } from './auth-crypto.js'
import { decryptProviderToken, encryptProviderToken } from './provider-crypto.js'
import worker from './worker.js'

const migrationPaths = [
  new URL('../migrations/0001_initial.sql', import.meta.url),
  new URL('../migrations/0002_auth_rate_limits.sql', import.meta.url),
  new URL('../migrations/0003_provider_preferences.sql', import.meta.url),
  new URL('../migrations/0004_direct_upload_sessions.sql', import.meta.url),
  new URL('../migrations/0005_password_recovery_codes.sql', import.meta.url),
]
const encryptionBytes = Buffer.alloc(32, 0x37)
const encryptionKey = encryptionBytes.toString('base64')
const providerConfig = {
  TOKEN_ENCRYPTION_KEY: encryptionKey,
  APP_BASE_URL: 'https://app.example.test',
  GOOGLE_CLIENT_ID: 'google-client',
  GOOGLE_CLIENT_SECRET: 'google-secret',
  GOOGLE_REDIRECT_URI: 'https://app.example.test/api/oauth/google/callback',
  MICROSOFT_CLIENT_ID: 'microsoft-client',
  MICROSOFT_CLIENT_SECRET: 'microsoft-secret',
  MICROSOFT_REDIRECT_URI: 'https://app.example.test/api/oauth/onedrive/callback',
  DROPBOX_CLIENT_ID: 'dropbox-client',
  DROPBOX_CLIENT_SECRET: 'dropbox-secret',
  DROPBOX_REDIRECT_URI: 'https://app.example.test/api/oauth/dropbox/callback',
}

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

async function createFixture(options = {}) {
  const database = new DatabaseSync(':memory:')
  database.exec('PRAGMA foreign_keys=ON')
  for (const migration of migrationPaths) database.exec(await readFile(migration, 'utf8'))
  for (const [id, email] of [['user-a', 'a@example.test'], ['user-b', 'b@example.test']]) {
    database.prepare(`
      INSERT INTO users(id, email, full_name, email_verified_at, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(id, email, `User ${id}`, Date.now(), Date.now(), Date.now())
  }
  const sessions = {}
  for (const userId of ['user-a', 'user-b']) {
    const rawToken = `session-${userId}`
    const csrfToken = `csrf-${userId}`
    database.prepare(`
      INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(await sha256Hex(rawToken), userId, csrfToken, Date.now(), Date.now() + 60 * 60 * 1000)
    sessions[userId] = { cookie: `nimbus_session=${rawToken}`, csrf: csrfToken }
  }
  const env = {
    DB: { prepare: sql => new LocalStatement(database, sql) },
    ...providerConfig,
    ...options,
  }
  return { env, database, sessions }
}

function makeRequest(path, { method = 'GET', body, session, csrf = true, extraCookie = '' } = {}) {
  const headers = {}
  if (body !== undefined) headers['content-type'] = 'application/json'
  if (session) headers.cookie = [session.cookie, extraCookie].filter(Boolean).join('; ')
  if (session && csrf) headers['x-csrf-token'] = session.csrf
  return new Request(`https://app.example.test${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

async function addAccount(database, {
  id = 'account-a',
  userId = 'user-a',
  provider = 'google',
  providerUserId = `${provider}-subject`,
  status = 'connected',
  token = { access_token: `${provider}-access`, refresh_token: `${provider}-refresh`, expires_at: Date.now() + 60 * 60 * 1000 },
} = {}) {
  const encrypted = await encryptProviderToken(token, encryptionKey)
  database.prepare(`
    INSERT INTO accounts(id, user_id, provider, provider_user_id, email, token_data, status)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(id, userId, provider, providerUserId, `${provider}-${userId}@example.test`, encrypted, status)
  return { id, userId, provider, token }
}

function stateCookie(response) {
  return response.headers.get('set-cookie')?.split(';', 1)[0] ?? ''
}

async function startOAuth(env, session, provider) {
  const response = await worker.fetch(makeRequest(`/api/oauth/${provider}/start`, {
    method: 'POST',
    session,
  }), env)
  return { response, body: await response.json(), cookie: stateCookie(response) }
}

async function finishOAuth(env, session, provider, state, cookie) {
  return worker.fetch(makeRequest(`/api/oauth/${provider}/callback?state=${encodeURIComponent(state)}&code=test-code`, {
    session,
    extraCookie: cookie,
  }), env)
}

function mockOAuthProvider(url) {
  if (url.pathname.endsWith('/token')) {
    if (url.hostname === 'oauth2.googleapis.com') {
      return Response.json({ access_token: 'google-access', refresh_token: 'google-refresh', expires_in: 3600 })
    }
    if (url.hostname === 'login.microsoftonline.com') {
      return Response.json({ access_token: 'onedrive-access', refresh_token: 'onedrive-refresh', expires_in: 3600 })
    }
    if (url.hostname === 'api.dropboxapi.com') {
      return Response.json({ access_token: 'dropbox-access', refresh_token: 'dropbox-refresh', expires_in: 14_400 })
    }
  }
  if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/oauth2/v2/userinfo')) {
    return Response.json({ id: 'google-subject', email: 'google@example.test', name: 'Google User' })
  }
  if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/drive/v3/about')) {
    return Response.json({ user: { displayName: 'Google User', emailAddress: 'google@example.test' }, storageQuota: { limit: '1000', usage: '250' } })
  }
  if (url.hostname === 'graph.microsoft.com' && url.pathname.endsWith('/me')) {
    return Response.json({ id: 'onedrive-subject', displayName: 'Microsoft User', mail: 'onedrive@example.test' })
  }
  if (url.hostname === 'graph.microsoft.com' && url.pathname.endsWith('/drive')) {
    return Response.json({ quota: { total: 2000, used: 400 } })
  }
  if (url.hostname === 'api.dropboxapi.com' && url.pathname.endsWith('/get_current_account')) {
    return Response.json({ account_id: 'dropbox-subject', email: 'dropbox@example.test', name: { display_name: 'Dropbox User' } })
  }
  if (url.hostname === 'api.dropboxapi.com' && url.pathname.endsWith('/get_space_usage')) {
    return Response.json({ used: 125, allocation: { '.tag': 'individual', allocated: 500 } })
  }
  throw new Error(`Unexpected mocked provider request: ${url.href}`)
}

test('Worker token encryption matches the existing AES-256-GCM iv.tag.ciphertext format', async () => {
  const payload = { access_token: 'test access', refresh_token: 'test refresh', expires_at: 123 }
  const encrypted = await encryptProviderToken(payload, encryptionKey)
  const [iv, tag, ciphertext] = encrypted.split('.').map(value => Buffer.from(value, 'base64'))
  const decipher = createDecipheriv('aes-256-gcm', encryptionBytes, iv)
  decipher.setAuthTag(tag)
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  assert.deepEqual(JSON.parse(plaintext.toString()), payload)
  assert.deepEqual(await decryptProviderToken(encrypted, encryptionKey), payload)

  const legacyIv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', encryptionBytes, legacyIv)
  const legacyCiphertext = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final()])
  const legacy = [
    legacyIv.toString('base64'),
    cipher.getAuthTag().toString('base64'),
    legacyCiphertext.toString('base64'),
  ].join('.')
  assert.deepEqual(await decryptProviderToken(legacy, encryptionKey), payload)
})

test('OAuth state is session-bound, one-time, expires, and permits all three connections simultaneously', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (input, init) => mockOAuthProvider(new URL(String(input)), init ?? {})
  t.after(() => { globalThis.fetch = originalFetch })

  const health = await worker.fetch(makeRequest('/api/health'), env)
  const healthBody = await health.json()
  assert.equal(healthBody.encryptionConfigured, true)
  assert.deepEqual(healthBody.providers.map(provider => provider.configured), [true, true, true])

  for (const provider of ['google', 'onedrive', 'dropbox']) {
    const started = await startOAuth(env, sessions['user-a'], provider)
    assert.equal(started.response.status, 200)
    assert.match(started.response.headers.get('set-cookie'), /HttpOnly/)
    assert.match(started.response.headers.get('set-cookie'), /Secure/)
    const authorization = new URL(started.body.authorizationUrl)
    const state = authorization.searchParams.get('state')
    assert.ok(state)
    assert.equal(authorization.searchParams.get('redirect_uri'), providerConfig[`${provider === 'onedrive' ? 'MICROSOFT' : provider.toUpperCase()}_REDIRECT_URI`])
    assert.equal(
      database.prepare('SELECT provider FROM oauth_states WHERE state=?').get(await sha256Hex(state)).provider,
      provider,
    )
    assert.equal(database.prepare('SELECT state FROM oauth_states').get().state === state, false)

    const finished = await finishOAuth(env, sessions['user-a'], provider, state, started.cookie)
    assert.equal(finished.status, 302)
    assert.match(finished.headers.get('location'), new RegExp(`storage_connected=${provider}`))
  }

  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM accounts WHERE user_id=?').get('user-a').count, 3)
  assert.deepEqual(
    database.prepare('SELECT provider FROM accounts WHERE user_id=? ORDER BY provider').all('user-a').map(row => row.provider),
    ['dropbox', 'google', 'onedrive'],
  )

  const reused = await startOAuth(env, sessions['user-a'], 'google')
  const reusedState = new URL(reused.body.authorizationUrl).searchParams.get('state')
  const firstCallback = await finishOAuth(env, sessions['user-a'], 'google', reusedState, reused.cookie)
  assert.equal(firstCallback.status, 302)
  const secondCallback = await finishOAuth(env, sessions['user-a'], 'google', reusedState, reused.cookie)
  assert.match(secondCallback.headers.get('location'), /storage_error=invalid_state/)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM accounts WHERE provider=? AND user_id=?').get('google', 'user-a').count, 1)

  const expired = await startOAuth(env, sessions['user-a'], 'dropbox')
  const expiredState = new URL(expired.body.authorizationUrl).searchParams.get('state')
  await database.prepare('UPDATE oauth_states SET expires_at=? WHERE state=?')
    .run(Date.now() - 1, await sha256Hex(expiredState))
  const expiredCallback = await finishOAuth(env, sessions['user-a'], 'dropbox', expiredState, expired.cookie)
  assert.match(expiredCallback.headers.get('location'), /storage_error=invalid_state/)
})

test('OAuth and account routes reject missing CSRF and prevent cross-tenant account access', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  await addAccount(database, { id: 'tenant-b-account', userId: 'user-b' })

  const badRedirectEnv = { ...env, GOOGLE_REDIRECT_URI: 'https://other.example.test/api/oauth/google/callback' }
  const badRedirect = await worker.fetch(makeRequest('/api/oauth/google/start', {
    method: 'POST',
    session: sessions['user-a'],
  }), badRedirectEnv)
  assert.equal(badRedirect.status, 503)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM oauth_states').get().count, 0)

  const started = await startOAuth(env, sessions['user-a'], 'google')
  const state = new URL(started.body.authorizationUrl).searchParams.get('state')
  const wrongTenant = await finishOAuth(env, sessions['user-b'], 'google', state, started.cookie)
  assert.match(wrongTenant.headers.get('location'), /storage_error=invalid_state/)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM accounts WHERE user_id=?').get('user-a').count, 0)

  const noCsrf = await worker.fetch(makeRequest('/api/oauth/google/start', {
    method: 'POST',
    session: sessions['user-a'],
    csrf: false,
  }), env)
  assert.equal(noCsrf.status, 403)
  assert.equal(database.prepare('SELECT user_id FROM oauth_states').get().user_id, 'user-a')

  const disconnect = await worker.fetch(makeRequest('/api/accounts/tenant-b-account', {
    method: 'DELETE',
    session: sessions['user-a'],
  }), env)
  assert.equal(disconnect.status, 404)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM accounts WHERE user_id=?').get('user-b').count, 1)

  const upload = await worker.fetch(makeRequest('/api/uploads/direct-session', {
    method: 'POST',
    session: sessions['user-a'],
    body: { accountId: 'tenant-b-account', filename: 'photo.jpg', mimeType: 'image/jpeg', size: 12 },
  }), env)
  assert.equal(upload.status, 404)
})

test('default destination is tenant-scoped, connected-only, persistent, and cleared on disconnect', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  await addAccount(database, { id: 'account-a', provider: 'google' })
  await addAccount(database, { id: 'account-a2', provider: 'onedrive' })
  await addAccount(database, { id: 'account-b', userId: 'user-b', provider: 'dropbox' })
  await addAccount(database, { id: 'needs-reconnect', provider: 'dropbox', status: 'reconnect_required' })

  const setDefault = async (accountId, session = sessions['user-a']) => worker.fetch(makeRequest('/api/preferences/upload-destination', {
    method: 'PUT',
    session,
    body: { accountId },
  }), env)
  assert.equal((await setDefault('account-a')).status, 200)
  assert.equal((await setDefault('account-a2')).status, 200)
  assert.equal((await setDefault('account-b')).status, 400)
  assert.equal((await setDefault('needs-reconnect')).status, 409)

  const bootstrap = await worker.fetch(makeRequest('/api/bootstrap', { session: sessions['user-a'] }), env)
  const data = await bootstrap.json()
  assert.equal(data.defaultUploadAccountId, 'account-a2')
  assert.equal(data.accounts.length, 3)
  assert.equal(JSON.stringify(data).includes('access_token'), false)
  assert.equal(JSON.stringify(data).includes('refresh_token'), false)
  assert.ok(data.accounts.find(account => account.id === 'account-a2').providerName)

  const disconnect = await worker.fetch(makeRequest('/api/accounts/account-a2', {
    method: 'DELETE',
    session: sessions['user-a'],
  }), env)
  assert.equal(disconnect.status, 204)
  assert.equal(database.prepare('SELECT default_account_id FROM user_preferences WHERE user_id=?').get('user-a').default_account_id, null)
  const afterDisconnect = await worker.fetch(makeRequest('/api/bootstrap', { session: sessions['user-a'] }), env)
  assert.equal((await afterDisconnect.json()).defaultUploadAccountId, null)
})

test('obsolete unpersisted direct-session route cannot expose provider access tokens', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  await addAccount(database, {
    id: 'dropbox-account',
    provider: 'dropbox',
    token: { access_token: 'dropbox-secret-token', refresh_token: 'dropbox-refresh', expires_at: Date.now() + 3_600_000 },
  })
  const response = await worker.fetch(makeRequest('/api/uploads/direct-session', {
    method: 'POST',
    session: sessions['user-a'],
    body: { accountId: 'dropbox-account', filename: 'photo.jpg', mimeType: 'image/jpeg', size: 1024 },
  }), env)
  assert.equal(response.status, 404)
  assert.equal((await response.text()).includes('dropbox-secret-token'), false)
})

test('local database enforces default-account ownership and deletion clears the preference', async t => {
  const { database } = await createFixture()
  t.after(() => database.close())
  await addAccount(database, { id: 'account-a', userId: 'user-a' })
  await addAccount(database, { id: 'account-b', userId: 'user-b' })
  assert.throws(() => database.prepare(`
    INSERT INTO user_preferences(user_id, default_account_id, updated_at) VALUES ('user-a', 'account-b', 1)
  `).run(), /Default storage account must be connected and owned by the user/)
  database.prepare(`
    INSERT INTO user_preferences(user_id, default_account_id, updated_at) VALUES ('user-a', 'account-a', 1)
  `).run()
  database.prepare('UPDATE accounts SET status=? WHERE user_id=? AND id=?').run('sync_error', 'user-a', 'account-a')
  assert.equal(database.prepare('SELECT default_account_id FROM user_preferences WHERE user_id=?').get('user-a').default_account_id, null)
  database.prepare('UPDATE accounts SET status=? WHERE user_id=? AND id=?').run('connected', 'user-a', 'account-a')
  database.prepare('UPDATE user_preferences SET default_account_id=?, updated_at=? WHERE user_id=?')
    .run('account-a', 2, 'user-a')
  database.prepare('DELETE FROM accounts WHERE user_id=? AND id=?').run('user-a', 'account-a')
  assert.equal(database.prepare('SELECT default_account_id FROM user_preferences WHERE user_id=?').get('user-a').default_account_id, null)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM accounts WHERE user_id=?').get('user-b').count, 1)
})
