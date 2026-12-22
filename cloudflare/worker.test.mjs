import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { onRequest } from '../functions/api/[[path]].js'
import worker from './worker.js'

test('health executes a D1 query before reporting readiness', async () => {
  let queried = false
  const response = await worker.fetch(
    new Request('https://api.example.test/api/health'),
    {
      DB: {
        prepare(query) {
          assert.equal(query, 'SELECT 1 AS ok')
          return {
            async first() {
              queried = true
              return { ok: 1 }
            },
          }
        },
      },
    },
  )

  assert.equal(response.status, 200)
  assert.equal(queried, true)
  const body = await response.json()
  assert.deepEqual(body, {
    status: 'ok',
    service: 'api',
    database: 'connected',
    emailConfigured: false,
    googleAuthConfigured: false,
    encryptionConfigured: false,
    providers: [
      { id: 'google', name: 'Google Drive', enabled: true, configured: false },
      { id: 'onedrive', name: 'Microsoft OneDrive', enabled: true, configured: false },
      { id: 'dropbox', name: 'Dropbox', enabled: true, configured: false },
    ],
  })
  assert.equal(response.headers.get('cache-control'), 'no-store')
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(response.headers.get('x-frame-options'), 'DENY')
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer')
  assert.equal(response.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains')
  assert.match(response.headers.get('content-security-policy'), /default-src 'none'/)
})

test('health reports Google readiness without exposing allowlist or OAuth values', async () => {
  const credentials = {
    GOOGLE_AUTH_CLIENT_ID: 'test-client-id',
    GOOGLE_AUTH_CLIENT_SECRET: 'test-client-secret',
    GOOGLE_AUTH_REDIRECT_URI: 'https://api.example.test/api/auth/google/callback',
    BETA_EMAIL_ALLOWLIST: 'ramatlotlogalaletsang@gmail.com,sebakokgosi@gmail.com',
  }
  const response = await worker.fetch(
    new Request('https://api.example.test/api/health'),
    {
      ...credentials,
      DB: { prepare() { return { async first() { return { ok: 1 } } } } },
    },
  )

  assert.equal(response.status, 200)
  const body = await response.json()
  assert.equal(body.googleAuthConfigured, true)
  const serialized = JSON.stringify(body)
  for (const value of Object.values(credentials)) {
    assert.equal(serialized.includes(value), false)
  }
})

test('health fails closed when D1 is missing, malformed, or unavailable', async () => {
  const unavailable = {
    prepare() {
      return { async first() { throw new Error('private database detail') } }
    },
  }
  const emptyResult = {
    prepare() {
      return { async first() { return null } }
    },
  }

  for (const DB of [undefined, {}, { prepare: null }, unavailable, emptyResult]) {
    const response = await worker.fetch(
      new Request('https://api.example.test/api/health'),
      { DB },
    )

    assert.equal(response.status, 503)
    const body = await response.json()
    assert.equal(body.status, 'error')
    assert.equal(typeof body.error, 'string')
    assert.equal(JSON.stringify(body).includes('private database detail'), false)
  }
})

test('health accepts GET only and unknown routes remain unavailable', async () => {
  const env = {
    DB: { prepare() { return { async first() { return { ok: 1 } } } } },
  }
  const wrongMethod = await worker.fetch(
    new Request('https://api.example.test/api/health', { method: 'POST' }),
    env,
  )
  const unauthenticatedSession = await worker.fetch(
    new Request('https://api.example.test/api/auth/session'),
    env,
  )
  const unknownPath = await worker.fetch(
    new Request('https://api.example.test/api/not-implemented'),
    env,
  )

  assert.equal(wrongMethod.status, 405)
  assert.equal(wrongMethod.headers.get('allow'), 'GET')
  assert.equal(unauthenticatedSession.status, 401)
  assert.equal(unknownPath.status, 404)
})

test('Pages API function forwards the request and preserves the Worker response', async () => {
  const request = new Request('https://app.example.test/api/health?probe=1')
  let forwarded
  const response = await onRequest({
    request,
    env: {
      API: {
        async fetch(value) {
          forwarded = value
          return Response.json({ source: 'worker' }, { status: 201 })
        },
      },
    },
  })

  assert.equal(forwarded, request)
  assert.equal(response.status, 201)
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(response.headers.get('x-frame-options'), 'DENY')
  assert.deepEqual(await response.json(), { source: 'worker' })
})

test('Pages API function preserves the Worker database failure response', async () => {
  const request = new Request('https://app.example.test/api/health')
  const response = await onRequest({
    request,
    env: {
      API: {
        fetch: (forwarded) => worker.fetch(forwarded, {
          DB: { prepare: () => ({ first: async () => { throw new Error('private database detail') } }) },
        }),
      },
    },
  })

  test('Pages API forwarding preserves same-origin HTTP-only session cookies', async () => {
    const response = await onRequest({
      request: new Request('https://app.example.test/api/auth/session'),
      env: {
        API: {
          async fetch() {
            return new Response(null, {
              status: 204,
              headers: { 'set-cookie': 'nimbus_session=opaque; Path=/; HttpOnly; Secure; SameSite=Lax' },
            })
          },
        },
      },
    })
    assert.equal(response.status, 204)
    assert.match(response.headers.get('set-cookie'), /HttpOnly/)
    assert.match(response.headers.get('set-cookie'), /Secure/)
    assert.match(response.headers.get('set-cookie'), /SameSite=Lax/)
  })

  assert.equal(response.status, 503)
  assert.equal(response.headers.get('content-security-policy'), "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'")
  assert.deepEqual(await response.json(), {
    status: 'error',
    error: 'Database is unavailable',
  })
})

test('Pages API function returns JSON errors if the Service Binding is unavailable', async () => {
  for (const API of [undefined, {}, { fetch: async () => { throw new Error('private service detail') } }]) {
    const response = await onRequest({
      request: new Request('https://app.example.test/api/unavailable'),
      env: { API },
    })

    assert.ok([502, 503].includes(response.status))
    assert.match(response.headers.get('content-type'), /application\/json/)
    assert.equal((await response.text()).includes('private service detail'), false)
  }
})

test('Worker and Pages Wrangler configs bind the API and keep secrets out of vars', async () => {
  const config = JSON.parse(await readFile(new URL('../wrangler.worker.jsonc', import.meta.url), 'utf8'))
  const [database] = config.d1_databases ?? []
  const pages = JSON.parse(await readFile(new URL('../wrangler.jsonc', import.meta.url), 'utf8'))
  const [service] = pages.services ?? []

  assert.equal(config.main, 'cloudflare/worker.js')
  assert.equal(database?.binding, 'DB')
  assert.match(database?.database_id ?? '', /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i)
  assert.equal(database?.migrations_dir, 'migrations')
  assert.deepEqual(config.triggers?.crons, ['37 3 * * *'])
  assert.equal(config.vars.AUTH_MODE, 'google-only-beta')
  assert.equal(config.vars.APP_BASE_URL, 'https://tlotlang-private-cloud-pages.pages.dev')
  assert.equal(config.vars.GOOGLE_AUTH_REDIRECT_URI, 'https://tlotlang-private-cloud-pages.pages.dev/api/auth/google/callback')
  assert.equal(config.vars.GOOGLE_REDIRECT_URI, 'https://tlotlang-private-cloud-pages.pages.dev/api/oauth/google/callback')
  assert.equal(config.vars.MICROSOFT_REDIRECT_URI, 'https://tlotlang-private-cloud-pages.pages.dev/api/oauth/onedrive/callback')
  assert.equal(config.vars.DROPBOX_REDIRECT_URI, 'https://tlotlang-private-cloud-pages.pages.dev/api/oauth/dropbox/callback')
  assert.ok(config.vars.GOOGLE_AUTH_CLIENT_ID)
  assert.equal(config.vars.GOOGLE_CLIENT_ID, config.vars.GOOGLE_AUTH_CLIENT_ID)
  for (const secretName of [
    'GOOGLE_AUTH_CLIENT_SECRET',
    'GOOGLE_CLIENT_SECRET',
    'BETA_EMAIL_ALLOWLIST',
    'TOKEN_ENCRYPTION_KEY',
  ]) {
    assert.equal(secretName in config.vars, false)
  }
  assert.equal(pages.pages_build_output_dir, './dist')
  assert.equal(service?.binding, 'API')
  assert.equal(service?.service, config.name)
  assert.equal('vars' in pages, false)
  await readFile(new URL('../migrations/0001_initial.sql', import.meta.url), 'utf8')
  await readFile(new URL('../migrations/0002_auth_rate_limits.sql', import.meta.url), 'utf8')
  await readFile(new URL('../migrations/0003_provider_preferences.sql', import.meta.url), 'utf8')
  await readFile(new URL('../migrations/0004_direct_upload_sessions.sql', import.meta.url), 'utf8')
  await readFile(new URL('../migrations/0005_password_recovery_codes.sql', import.meta.url), 'utf8')
  await readFile(new URL('../migrations/0006_provider_file_index.sql', import.meta.url), 'utf8')
})

test('static Pages policy includes strict defaults and required direct-provider origins', async () => {
  const headers = await readFile(new URL('../public/_headers', import.meta.url), 'utf8')
  assert.match(headers, /Content-Security-Policy: default-src 'self'/)
  assert.match(headers, /frame-ancestors 'none'/)
  assert.match(headers, /Strict-Transport-Security: max-age=31536000/)
  assert.ok(headers.includes('https://content.dropboxapi.com'))
  assert.ok(headers.includes('https://*.1drv.com'))
  assert.ok(headers.includes('https://1drv.ms'))
  assert.ok(headers.includes('https://docs.google.com'))
  assert.ok(headers.includes('https://drive.usercontent.google.com'))
})
