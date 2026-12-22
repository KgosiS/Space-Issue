import assert from 'node:assert/strict'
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
  new URL('../migrations/0006_provider_file_index.sql', import.meta.url),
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

async function createFixture() {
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
    DB: {
      prepare: sql => new LocalStatement(database, sql),
      async batch(statements) {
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
    ...providerConfig,
  }
  return { env, database, sessions }
}

function makeRequest(path, { method = 'GET', body, session, csrf = true } = {}) {
  const headers = {}
  if (body !== undefined) headers['content-type'] = 'application/json'
  if (session) headers.cookie = session.cookie
  if (session && csrf) headers['x-csrf-token'] = session.csrf
  return new Request(`https://app.example.test${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

function makeDropboxChunkRequest(path, { body, session, contentRange } = {}) {
  return new Request(`https://app.example.test${path}`, {
    method: 'POST',
    headers: {
      cookie: session.cookie,
      'x-csrf-token': session.csrf,
      'content-range': contentRange,
      'content-type': 'application/octet-stream',
    },
    body,
  })
}

async function addAccount(database, {
  id,
  userId = 'user-a',
  provider,
  token = { access_token: `${provider}-access`, refresh_token: `${provider}-refresh`, expires_at: Date.now() + 60 * 60 * 1000 },
} = {}) {
  const encrypted = await encryptProviderToken(token, encryptionKey)
  database.prepare(`
    INSERT INTO accounts(
      id, user_id, provider, provider_user_id, email, token_data,
      storage_total, storage_used, storage_available, last_synced_at, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected')
  `).run(
    id, userId, provider, `${id}-subject`, `${provider}-${userId}@example.test`,
    encrypted, 1_000_000_000, 0, 1_000_000_000, Date.now(),
  )
  return { id, userId, provider }
}

function mockFetch(t, handler) {
  const original = globalThis.fetch
  globalThis.fetch = (input, init) => handler(new URL(String(input)), init ?? {})
  t.after(() => { globalThis.fetch = original })
}

function countD1Queries(env) {
  const database = env.DB
  let count = 0
  class CountedStatement {
    constructor(statement) { this.statement = statement }
    bind(...values) { return new CountedStatement(this.statement.bind(...values)) }
    first() { count++; return this.statement.first() }
    all() { count++; return this.statement.all() }
    run() { count++; return this.statement.run() }
  }
  env.DB = {
    prepare(sql) { return new CountedStatement(database.prepare(sql)) },
    batch(statements) {
      count++
      return database.batch(statements.map(statement => statement.statement))
    },
  }
  return {
    get count() { return count },
    reset() { count = 0 },
  }
}

const file = (name, checksum, accountId) => ({
  clientId: crypto.randomUUID(),
  name,
  size: 1024,
  mimeType: 'image/jpeg',
  checksum,
  ...(accountId ? { accountId } : {}),
})

async function createBatch(env, session, files) {
  const response = await worker.fetch(makeRequest('/api/uploads/batches', {
    method: 'POST',
    session,
    body: { files },
  }), env)
  return { response, body: await response.json() }
}

async function makeUploadJob(env, session, uploadFile) {
  const result = await createBatch(env, session, [{
    name: uploadFile.name,
    size: uploadFile.size,
    mimeType: uploadFile.mimeType,
    checksum: uploadFile.checksum,
    accountId: uploadFile.accountId,
    groupName: 'test',
  }])
  assert.equal(result.response.status, 201)
  return result.body.jobs[0]
}

test('upload planning uses only the selected/default tenant account and rejects duplicates and invalid metadata', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const accountA = await addAccount(database, { id: 'account-a', provider: 'google' })
  const accountB = await addAccount(database, { id: 'account-b', userId: 'user-b', provider: 'dropbox' })
  database.prepare(`
    INSERT INTO user_preferences(user_id, default_account_id, updated_at) VALUES (?, ?, ?)
  `).run('user-a', accountA.id, Date.now())

  const planned = await worker.fetch(makeRequest('/api/uploads/plan', {
    method: 'POST',
    session: sessions['user-a'],
    body: { files: [file('photo.jpg', 'a'.repeat(64)), file('cross.jpg', 'b'.repeat(64), accountB.id)] },
  }), env)
  assert.equal(planned.status, 200)
  const plan = await planned.json()
  assert.equal(plan.jobs[0].accepted, true)
  assert.equal(plan.jobs[0].account.id, accountA.id)
  assert.equal(plan.jobs[1].accepted, false)

  const invalid = await worker.fetch(makeRequest('/api/uploads/plan', {
    method: 'POST',
    session: sessions['user-a'],
    body: { files: [file('../unsafe.jpg', 'c'.repeat(64))] },
  }), env)
  assert.equal(invalid.status, 400)

  const batch = await createBatch(env, sessions['user-a'], [{
    ...file('same.jpg', 'd'.repeat(64), accountA.id),
    groupName: 'test',
  }])
  assert.equal(batch.response.status, 201)
  database.prepare('INSERT INTO upload_batches(id, user_id, created_at, status) VALUES (?, ?, ?, ?)')
    .run('race-batch', 'user-a', Date.now(), 'Uploading')
  assert.throws(() => database.prepare(`
    INSERT INTO upload_jobs(
      id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id,
      group_name, status, bytes_transferred, started_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Preparing', 0, ?)
  `).run(
    'racing-job', 'user-a', 'race-batch', 'same.jpg', 'image/jpeg', 1024,
    'd'.repeat(64), accountA.id, '', Date.now(),
  ), /UNIQUE constraint failed/)
  const duplicate = await createBatch(env, sessions['user-a'], [{
    ...file('same.jpg', 'd'.repeat(64), accountA.id),
    groupName: 'test',
  }])
  assert.equal(duplicate.response.status, 409)

  const crossTenantSession = await worker.fetch(makeRequest(
    `/api/uploads/${batch.body.jobs[0].id}/session`,
    { method: 'POST', session: sessions['user-b'] },
  ), env)
  assert.equal(crossTenantSession.status, 404)
})

test('upload planning and batch creation reject files that exceed verified account space', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const account = await addAccount(database, { id: 'limited-account', provider: 'google' })
  database.prepare('UPDATE accounts SET storage_available=1500 WHERE id=?').run(account.id)
  const files = [
    file('first.jpg', 'e'.repeat(64), account.id),
    file('second.jpg', 'f'.repeat(64), account.id),
  ]

  const planned = await worker.fetch(makeRequest('/api/uploads/plan', {
    method: 'POST',
    session: sessions['user-a'],
    body: { files },
  }), env)
  assert.equal(planned.status, 200)
  const plan = await planned.json()
  assert.equal(plan.jobs[0].accepted, true)
  assert.equal(plan.jobs[1].accepted, false)
  assert.match(plan.jobs[1].error, /Not enough verified storage space/)

  const batch = await createBatch(env, sessions['user-a'], files.map(item => ({
    ...item,
    groupName: 'limited batch',
  })))
  assert.equal(batch.response.status, 409)
  assert.match(batch.body.error, /Not enough verified storage space/)

  const firstUpload = await createBatch(env, sessions['user-a'], [{
    ...file('reserved.jpg', '9'.repeat(64), account.id),
    groupName: 'reserved bytes',
  }])
  assert.equal(firstUpload.response.status, 201)
  const nextPlan = await worker.fetch(makeRequest('/api/uploads/plan', {
    method: 'POST',
    session: sessions['user-a'],
    body: { files: [file('next.jpg', '8'.repeat(64), account.id)] },
  }), env)
  assert.equal((await nextPlan.json()).jobs[0].accepted, false)

  const unlimited = await addAccount(database, { id: 'unlimited-google-account', provider: 'google' })
  database.prepare(`
    UPDATE accounts SET storage_total=NULL, storage_used=123,
      storage_available=NULL, last_synced_at=? WHERE id=?
  `).run(Date.now(), unlimited.id)
  const unlimitedFile = file('unlimited.jpg', '7'.repeat(64), unlimited.id)
  const unlimitedPlan = await worker.fetch(makeRequest('/api/uploads/plan', {
    method: 'POST',
    session: sessions['user-a'],
    body: { files: [unlimitedFile] },
  }), env)
  assert.equal((await unlimitedPlan.json()).jobs[0].accepted, true)
  const unlimitedBatch = await createBatch(env, sessions['user-a'], [{
    ...unlimitedFile,
    groupName: 'unlimited destination',
  }])
  assert.equal(unlimitedBatch.response.status, 201)
})

test('200-file upload planning and batch creation stay within the D1 Free query ceiling', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const account = await addAccount(database, { id: 'bulk-account', provider: 'google' })
  const queryCounter = countD1Queries(env)
  const files = Array.from({ length: 200 }, (_, index) => file(
    `photo-${index}.jpg`,
    index.toString(16).padStart(64, '0'),
    account.id,
  ))

  const plan = await worker.fetch(makeRequest('/api/uploads/plan', {
    method: 'POST',
    session: sessions['user-a'],
    body: { files },
  }), env)
  assert.equal(plan.status, 200)
  assert.equal((await plan.json()).jobs.filter(job => job.accepted).length, 200)
  assert.ok(queryCounter.count <= 50, `planning used ${queryCounter.count} D1 queries`)

  queryCounter.reset()
  const batch = await createBatch(env, sessions['user-a'], files.map(item => ({
    ...item,
    groupName: 'bulk test',
  })))
  assert.equal(batch.response.status, 201)
  assert.equal(batch.body.jobs.length, 200)
  assert.ok(queryCounter.count <= 50, `batch creation used ${queryCounter.count} D1 queries`)
})

test('upload planning uses a D1-backed per-session rate limit shared across request IPs', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const send = async ip => worker.fetch(new Request('https://app.example.test/api/uploads/plan', {
    method: 'POST',
    headers: {
      cookie: sessions['user-a'].cookie,
      'x-csrf-token': sessions['user-a'].csrf,
      'content-type': 'application/json',
      'cf-connecting-ip': ip,
    },
    body: JSON.stringify({ files: [] }),
  }), env)

  for (let index = 0; index < 30; index++) {
    const response = await send(index % 2 ? '198.51.100.1' : '198.51.100.2')
    assert.equal(response.status, 400)
  }
  const limited = await send('198.51.100.3')
  assert.equal(limited.status, 429)
  assert.match(limited.headers.get('retry-after'), /^\d+$/)
  assert.equal(database.prepare('SELECT attempts FROM auth_rate_limits').get().attempts, 31)

  for (let index = 0; index < 30; index++) {
    const response = await worker.fetch(new Request('https://app.example.test/api/uploads/plan', {
      method: 'POST',
      headers: {
        cookie: `nimbus_session=fake-session-${index}`,
        'content-type': 'application/json',
        'cf-connecting-ip': '198.51.100.10',
      },
      body: JSON.stringify({ files: [] }),
    }), env)
    assert.equal(response.status, 401)
  }
  const fakeCookieLimit = await worker.fetch(new Request('https://app.example.test/api/uploads/plan', {
    method: 'POST',
    headers: {
      cookie: 'nimbus_session=fake-session-final',
      'content-type': 'application/json',
      'cf-connecting-ip': '198.51.100.10',
    },
    body: JSON.stringify({ files: [] }),
  }), env)
  assert.equal(fakeCookieLimit.status, 429)
})

test('Google Drive and OneDrive upload sessions are tenant-scoped and completion is provider-verified', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const accounts = {}
  for (const provider of ['google', 'onedrive']) {
    accounts[provider] = await addAccount(database, { id: `${provider}-account`, provider })
  }
  const providers = {
    google: { name: 'google-photo.jpg', checksum: '1'.repeat(64), fileId: 'google-file', providerChecksumType: 'md5' },
    onedrive: { name: 'onedrive-photo.jpg', checksum: '2'.repeat(64), fileId: 'onedrive-file', providerChecksumType: 'sha256' },
    dropbox: { name: 'dropbox-photo.jpg', checksum: '3'.repeat(64), fileId: 'id:dropbox-file', providerChecksumType: 'dropbox_content_hash' },
  }
  mockFetch(t, async url => {
    if (url.hostname === 'www.googleapis.com' && url.pathname === '/upload/drive/v3/files') {
      return new Response(null, {
        status: 200,
        headers: { location: 'https://www.googleapis.com/upload/drive/v3/files?upload_id=google-session' },
      })
    }
    if (url.hostname === 'graph.microsoft.com' && url.pathname.endsWith('/createUploadSession')) {
      return Response.json({
        uploadUrl: 'https://upload.example.test/onedrive-session',
        expirationDateTime: new Date(Date.now() + 3600_000).toISOString(),
      })
    }
    if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/google-file')) {
      return Response.json({ id: 'google-file', name: providers.google.name, size: 1024, mimeType: 'image/jpeg', md5Checksum: 'google-md5', trashed: false })
    }
    if (url.hostname === 'graph.microsoft.com' && url.pathname.endsWith('/onedrive-file')) {
      return Response.json({ id: 'onedrive-file', name: providers.onedrive.name, size: 1024, file: { mimeType: 'image/jpeg', hashes: { sha256Hash: 'onedrive-sha256' } }, parentReference: { path: '/' } })
    }
    if (url.hostname === 'api.dropboxapi.com' && url.pathname.endsWith('/files/get_metadata')) {
      return Response.json({ id: 'id:dropbox-file', '.tag': 'file', name: providers.dropbox.name, size: 1024, content_hash: 'dropbox-content-hash', path_display: '/dropbox-photo.jpg' })
    }
    throw new Error(`Unexpected mocked provider request: ${url.href}`)
  })

  for (const provider of ['google', 'onedrive']) {
    const job = await makeUploadJob(env, sessions['user-a'], {
      ...file(providers[provider].name, providers[provider].checksum, accounts[provider].id),
    })
    const prepared = await worker.fetch(makeRequest(`/api/uploads/${job.id}/session`, {
      method: 'POST',
      session: sessions['user-a'],
    }), env)
    assert.equal(prepared.status, 200)
    const session = await prepared.json()
    assert.equal(session.provider, provider)
    if (provider === 'google') assert.match(session.sessionUrl, /^https:\/\/www\.googleapis\.com\//)
    if (provider === 'onedrive') {
      assert.match(session.uploadUrl, /^https:\/\/upload\.example\.test\//)
      assert.equal(session.authorizationHeader, undefined)
      assert.equal(session.fragmentSize, 10 * 1024 * 1024)
      assert.equal(session.fragmentSize % (320 * 1024), 0)
      assert.ok(session.fragmentSize < 60 * 1024 * 1024)
    }
    const persistedSession = database.prepare('SELECT session_data FROM upload_jobs WHERE id=?').get(job.id)?.session_data
    assert.ok(persistedSession)
    assert.equal(persistedSession.includes('google-session'), false)
    assert.equal(persistedSession.includes('onedrive-session'), false)

    const completed = await worker.fetch(makeRequest(`/api/uploads/${job.id}/complete`, {
      method: 'POST',
      session: sessions['user-a'],
      body: { providerFileId: providers[provider].fileId },
    }), env)
    const completedText = await completed.text()
    assert.equal(completed.status, 200, completedText)
    const completedBody = JSON.parse(completedText)
    assert.equal(completedBody.media.providerChecksumType, providers[provider].providerChecksumType)
    assert.equal(database.prepare('SELECT status FROM upload_jobs WHERE id=?').get(job.id).status, 'Completed')
    assert.equal(database.prepare('SELECT COUNT(*) AS count FROM media WHERE job_id=?').get(job.id).count, 1)
  }
  const bootstrap = await worker.fetch(makeRequest('/api/bootstrap', { session: sessions['user-a'] }), env)
  const data = await bootstrap.json()
  assert.equal(data.directUploadsEnabled, true)
  assert.equal(JSON.stringify(data).includes('dropbox-access'), false)
  assert.equal(JSON.stringify(data).includes('dropbox-refresh'), false)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM media WHERE user_id=?').get('user-a').count, 2)
})

test('Dropbox uploads proxy chunks through the API and keep provider credentials server-side', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const account = await addAccount(database, { id: 'dropbox-account', provider: 'dropbox' })
  const uploadFile = { ...file('dropbox-photo.jpg', 'a'.repeat(64), account.id), size: 1024 }
  const job = await makeUploadJob(env, sessions['user-a'], uploadFile)
  const requestedChunks = []
  let appendAttempts = 0
  mockFetch(t, async (url, init) => {
    if (url.hostname === 'content.dropboxapi.com' && url.pathname.endsWith('/upload_session/start')) {
      assert.equal(init.headers['authorization'], 'Bearer dropbox-access')
      return Response.json({ session_id: 'private-dropbox-session' })
    }
    if (url.hostname === 'content.dropboxapi.com' && url.pathname.endsWith('/upload_session/append_v2')) {
      appendAttempts++
      if (appendAttempts === 1) {
        return Response.json({
          error: { '.tag': 'incorrect_offset', incorrect_offset: { correct_offset: 256 } },
        }, { status: 409 })
      }
      requestedChunks.push({ offset: JSON.parse(init.headers['dropbox-api-arg']).cursor.offset, size: init.body.byteLength })
      return new Response(null, { status: 200 })
    }
    if (url.hostname === 'content.dropboxapi.com' && url.pathname.endsWith('/upload_session/finish')) {
      const args = JSON.parse(init.headers['dropbox-api-arg'])
      assert.equal(args.cursor.offset, 512)
      assert.equal(args.commit.autorename, false)
      requestedChunks.push({ offset: args.cursor.offset, size: init.body.byteLength })
      return Response.json({ id: 'id:dropbox-file', name: uploadFile.name, size: uploadFile.size })
    }
    if (url.hostname === 'api.dropboxapi.com' && url.pathname.endsWith('/files/get_metadata')) {
      return Response.json({
        id: 'id:dropbox-file',
        '.tag': 'file',
        name: uploadFile.name,
        size: uploadFile.size,
        content_hash: 'dropbox-content-hash',
        path_display: `/${uploadFile.name}`,
      })
    }
    throw new Error(`Unexpected Dropbox request: ${url.href}`)
  })

  const session = await worker.fetch(makeRequest(`/api/uploads/${job.id}/session`, {
    method: 'POST',
    session: sessions['user-a'],
  }), env)
  assert.equal(session.status, 200)
  const sessionBody = await session.json()
  assert.equal(sessionBody.provider, 'dropbox')
  assert.equal(sessionBody.bytesTransferred, 0)
  assert.equal(sessionBody.accessToken, undefined)
  assert.equal(sessionBody.sessionId, undefined)
  assert.equal(sessionBody.sessionUrls, undefined)
  assert.equal(JSON.stringify(sessionBody).includes('dropbox-access'), false)
  assert.equal(JSON.stringify(sessionBody).includes('private-dropbox-session'), false)
  const storedSession = await decryptProviderToken(
    database.prepare('SELECT session_data FROM upload_jobs WHERE id=?').get(job.id).session_data,
    encryptionKey,
  )
  assert.equal(storedSession.sessionId, 'private-dropbox-session')

  const staleOffset = await worker.fetch(makeDropboxChunkRequest(`/api/uploads/${job.id}/chunk`, {
    body: new Uint8Array(512),
    contentRange: 'bytes 1-512/1024',
    session: sessions['user-a'],
  }), env)
  assert.equal(staleOffset.status, 409)
  assert.equal((await staleOffset.json()).correctOffset, 0)

  const firstChunk = await worker.fetch(makeDropboxChunkRequest(`/api/uploads/${job.id}/chunk`, {
    body: new Uint8Array(512),
    contentRange: 'bytes 0-511/1024',
    session: sessions['user-a'],
  }), env)
  assert.equal(firstChunk.status, 409)
  assert.equal((await firstChunk.json()).correctOffset, 256)
  assert.equal(database.prepare('SELECT bytes_transferred FROM upload_jobs WHERE id=?').get(job.id).bytes_transferred, 256)

  const resumedChunk = await worker.fetch(makeDropboxChunkRequest(`/api/uploads/${job.id}/chunk`, {
    body: new Uint8Array(256),
    contentRange: 'bytes 256-511/1024',
    session: sessions['user-a'],
  }), env)
  assert.equal(resumedChunk.status, 200)
  assert.equal((await resumedChunk.json()).bytesTransferred, 512)

  const spoofedProgress = await worker.fetch(makeRequest(`/api/uploads/${job.id}/progress`, {
    method: 'POST',
    session: sessions['user-a'],
    body: { bytesTransferred: 1024 },
  }), env)
  assert.equal(spoofedProgress.status, 409)
  assert.equal(database.prepare('SELECT bytes_transferred FROM upload_jobs WHERE id=?').get(job.id).bytes_transferred, 512)

  const finalChunk = await worker.fetch(makeDropboxChunkRequest(`/api/uploads/${job.id}/chunk`, {
    body: new Uint8Array(512),
    contentRange: 'bytes 512-1023/1024',
    session: sessions['user-a'],
  }), env)
  assert.equal(finalChunk.status, 200)
  const finished = await finalChunk.json()
  assert.equal(finished.providerFileId, 'id:dropbox-file')
  assert.equal(JSON.stringify(finished).includes('dropbox-access'), false)
  assert.deepEqual(requestedChunks, [{ offset: 256, size: 256 }, { offset: 512, size: 512 }])

  const completion = await worker.fetch(makeRequest(`/api/uploads/${job.id}/complete`, {
    method: 'POST',
    session: sessions['user-a'],
    body: { providerFileId: finished.providerFileId },
  }), env)
  assert.equal(completion.status, 200, await completion.text())
  assert.equal(database.prepare('SELECT status FROM upload_jobs WHERE id=?').get(job.id).status, 'Completed')
  const bootstrap = await worker.fetch(makeRequest('/api/bootstrap', { session: sessions['user-a'] }), env)
  assert.equal((await bootstrap.json()).directUploadsEnabled, true)
})

test('refresh-token rotation is preserved and revoked provider tokens require reconnection', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const tokens = {}
  for (const [provider, refreshToken] of [
    ['google', 'google-old-refresh'],
    ['onedrive', 'onedrive-old-refresh'],
  ]) {
    tokens[provider] = await addAccount(database, {
      id: `${provider}-account`,
      provider,
      token: { access_token: 'expired', refresh_token: refreshToken, expires_at: Date.now() - 1 },
    })
  }
  const revoked = await addAccount(database, {
    id: 'revoked-google',
    provider: 'google',
    token: { access_token: 'expired', refresh_token: 'revoked-refresh', expires_at: Date.now() - 1 },
  })
  database.prepare(`
    INSERT INTO user_preferences(user_id, default_account_id, updated_at) VALUES (?, ?, ?)
  `).run('user-a', revoked.id, Date.now())

  mockFetch(t, async (url, init) => {
    if (url.pathname.endsWith('/token')) {
      const request = new URLSearchParams(String(init.body))
      if (request.get('refresh_token') === 'revoked-refresh') {
        return Response.json({ error: 'invalid_grant' }, { status: 400 })
      }
      if (url.hostname === 'oauth2.googleapis.com') {
        return Response.json({ access_token: 'fresh-google', refresh_token: 'google-rotated', expires_in: 3600 })
      }
      if (url.hostname === 'login.microsoftonline.com') {
        return Response.json({ access_token: 'fresh-onedrive', expires_in: 3600 })
      }
      return Response.json({ access_token: 'fresh-dropbox', expires_in: 3600 })
    }
    if (url.hostname === 'www.googleapis.com' && url.pathname === '/upload/drive/v3/files') {
      return new Response(null, {
        status: 200,
        headers: { location: 'https://www.googleapis.com/upload/drive/v3/files?upload_id=refresh-test' },
      })
    }
    if (url.hostname === 'graph.microsoft.com' && url.pathname.endsWith('/createUploadSession')) {
      return Response.json({
        uploadUrl: 'https://upload.example.test/refresh-test',
        expirationDateTime: new Date(Date.now() + 3600_000).toISOString(),
      })
    }
    throw new Error(`Unexpected mocked provider request: ${url.href}`)
  })

  for (const provider of ['google', 'onedrive']) {
    const job = await makeUploadJob(env, sessions['user-a'], {
      ...file(`${provider}.jpg`, `${provider.length}`.repeat(64), tokens[provider].id),
    })
    const response = await worker.fetch(makeRequest(`/api/uploads/${job.id}/session`, {
      method: 'POST',
      session: sessions['user-a'],
    }), env)
    assert.equal(response.status, 200)
    const result = await response.json()
    assert.equal(JSON.stringify(result).includes('fresh-google'), false)
    assert.equal(JSON.stringify(result).includes('fresh-onedrive'), false)
  }

  const googleToken = await decryptProviderToken(
    database.prepare('SELECT token_data FROM accounts WHERE id=?').get(tokens.google.id).token_data,
    encryptionKey,
  )
  const onedriveToken = await decryptProviderToken(
    database.prepare('SELECT token_data FROM accounts WHERE id=?').get(tokens.onedrive.id).token_data,
    encryptionKey,
  )
  assert.equal(googleToken.access_token, 'fresh-google')
  assert.equal(googleToken.refresh_token, 'google-rotated')
  assert.equal(onedriveToken.access_token, 'fresh-onedrive')
  assert.equal(onedriveToken.refresh_token, 'onedrive-old-refresh')

  const revokedJob = await makeUploadJob(env, sessions['user-a'], {
    ...file('revoked.jpg', 'f'.repeat(64), revoked.id),
  })
  const failed = await worker.fetch(makeRequest(`/api/uploads/${revokedJob.id}/session`, {
    method: 'POST',
    session: sessions['user-a'],
  }), env)
  assert.equal(failed.status, 401)
  assert.equal(database.prepare('SELECT status FROM accounts WHERE id=?').get(revoked.id).status, 'reconnect_required')
  assert.equal(database.prepare('SELECT default_account_id FROM user_preferences WHERE user_id=?').get('user-a').default_account_id, null)
})

test('provider metadata mismatch and failed D1 writes never report upload success', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const account = await addAccount(database, { id: 'google-account', provider: 'google' })
  const uploadFile = { ...file('photo.jpg', '4'.repeat(64), account.id) }
  const job = await makeUploadJob(env, sessions['user-a'], uploadFile)
  mockFetch(t, async url => {
    if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/wrong-file')) {
      return Response.json({ id: 'wrong-file', name: 'other.jpg', size: 1024, mimeType: 'image/jpeg', trashed: false })
    }
    if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/good-file')) {
      return Response.json({ id: 'good-file', name: 'photo.jpg', size: 1024, mimeType: 'image/jpeg', trashed: false })
    }
    throw new Error(`Unexpected mocked provider request: ${url.href}`)
  })
  const mismatch = await worker.fetch(makeRequest(`/api/uploads/${job.id}/complete`, {
    method: 'POST',
    session: sessions['user-a'],
    body: { providerFileId: 'wrong-file' },
  }), env)
  assert.equal(mismatch.status, 409)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM media').get().count, 0)

  const failingDb = {
    prepare: sql => env.DB.prepare(sql),
    async batch() { throw new Error('injected D1 write failure') },
  }
  const failure = await worker.fetch(makeRequest(`/api/uploads/${job.id}/complete`, {
    method: 'POST',
    session: sessions['user-a'],
    body: { providerFileId: 'good-file' },
  }), { ...env, DB: failingDb })
  assert.equal(failure.status, 503)
  assert.equal((await failure.json()).error.includes('injected'), false)
  assert.equal(database.prepare('SELECT status FROM upload_jobs WHERE id=?').get(job.id).status, 'Verifying')
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM media').get().count, 0)
})

test('direct-link and delete APIs are tenant-scoped and distinguish provider deletion from metadata removal', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const account = await addAccount(database, { id: 'google-account', provider: 'google' })
  const job = await makeUploadJob(env, sessions['user-a'], {
    ...file('photo.jpg', '5'.repeat(64), account.id),
  })
  mockFetch(t, async (url, init) => {
    if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/verified-file') && (init.method ?? 'GET') === 'GET') {
      return Response.json({
        id: 'verified-file',
        name: 'photo.jpg',
        size: 1024,
        mimeType: 'image/jpeg',
        trashed: false,
        webContentLink: 'https://drive.usercontent.google.com/download?id=verified-file',
      })
    }
    if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/verified-file') && init.method === 'DELETE') {
      return new Response(null, { status: 204 })
    }
    if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/deleted-file') && (init.method ?? 'GET') === 'GET') {
      return Response.json({
        id: 'deleted-file',
        name: 'second.jpg',
        size: 1024,
        mimeType: 'image/jpeg',
        trashed: false,
      })
    }
    if (url.hostname === 'www.googleapis.com' && url.pathname.endsWith('/deleted-file') && init.method === 'DELETE') {
      return new Response(null, { status: 204 })
    }
    throw new Error(`Unexpected mocked provider request: ${url.href}`)
  })
  const completed = await worker.fetch(makeRequest(`/api/uploads/${job.id}/complete`, {
    method: 'POST',
    session: sessions['user-a'],
    body: { providerFileId: 'verified-file' },
  }), env)
  assert.equal(completed.status, 200)
  const { media } = await completed.json()
  const link = await worker.fetch(makeRequest(`/api/media/${media.id}/link`, {
    session: sessions['user-a'],
  }), env)
  assert.equal(link.status, 200)
  assert.equal((await link.json()).url, 'https://drive.usercontent.google.com/download?id=verified-file')

  const otherTenant = await worker.fetch(makeRequest(`/api/media/${media.id}/link`, {
    session: sessions['user-b'],
  }), env)
  assert.equal(otherTenant.status, 404)

  const removed = await worker.fetch(makeRequest(`/api/media/${media.id}`, {
    method: 'DELETE',
    session: sessions['user-a'],
    body: { deleteFromProvider: false },
  }), env)
  assert.deepEqual(await removed.json(), { removed: true, providerFileDeleted: false })
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM media WHERE id=?').get(media.id).count, 0)
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM upload_jobs WHERE id=?').get(job.id).count, 1)

  const secondJob = await makeUploadJob(env, sessions['user-a'], {
    ...file('second.jpg', '7'.repeat(64), account.id),
  })
  const secondComplete = await worker.fetch(makeRequest(`/api/uploads/${secondJob.id}/complete`, {
    method: 'POST',
    session: sessions['user-a'],
    body: { providerFileId: 'deleted-file' },
  }), env)
  assert.equal(secondComplete.status, 200)
  const secondMedia = (await secondComplete.json()).media
  const providerDeleted = await worker.fetch(makeRequest(`/api/media/${secondMedia.id}`, {
    method: 'DELETE',
    session: sessions['user-a'],
    body: { deleteFromProvider: true },
  }), env)
  assert.deepEqual(await providerDeleted.json(), { removed: true, providerFileDeleted: true })
  assert.equal(database.prepare('SELECT COUNT(*) AS count FROM media WHERE id=?').get(secondMedia.id).count, 0)
})

test('cancelled upload jobs lose their resumable capability and cannot later complete', async t => {
  const { env, database, sessions } = await createFixture()
  t.after(() => database.close())
  const account = await addAccount(database, { id: 'google-account', provider: 'google' })
  const job = await makeUploadJob(env, sessions['user-a'], {
    ...file('photo.jpg', '6'.repeat(64), account.id),
  })
  mockFetch(t, async url => {
    if (url.hostname === 'www.googleapis.com' && url.pathname === '/upload/drive/v3/files') {
      return new Response(null, {
        status: 200,
        headers: { location: 'https://www.googleapis.com/upload/drive/v3/files?upload_id=cancel-session' },
      })
    }
    throw new Error(`Unexpected mocked provider request: ${url.href}`)
  })
  const prepared = await worker.fetch(makeRequest(`/api/uploads/${job.id}/session`, {
    method: 'POST',
    session: sessions['user-a'],
  }), env)
  assert.equal(prepared.status, 200)
  const cancelled = await worker.fetch(makeRequest(`/api/uploads/${job.id}/cancel`, {
    method: 'POST',
    session: sessions['user-a'],
  }), env)
  assert.equal(cancelled.status, 200)
  assert.equal(database.prepare('SELECT status, session_data FROM upload_jobs WHERE id=?').get(job.id).status, 'Cancelled')
  assert.equal(database.prepare('SELECT session_data FROM upload_jobs WHERE id=?').get(job.id).session_data, null)
  const complete = await worker.fetch(makeRequest(`/api/uploads/${job.id}/complete`, {
    method: 'POST',
    session: sessions['user-a'],
    body: { providerFileId: 'not-uploaded' },
  }), env)
  assert.equal(complete.status, 409)
})
