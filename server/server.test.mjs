import assert from 'node:assert/strict'
import { createServer } from 'node:net'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomBytes, scryptSync } from 'node:crypto'
import { spawn } from 'node:child_process'
import { after, before, test } from 'node:test'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const password = 'Test-only owner passphrase 2026!'
const salt = randomBytes(16).toString('hex')
const passwordHash = `scrypt$${salt}$${scryptSync(password, salt, 64).toString('hex')}`
let directory
let child
let baseUrl

async function unusedPort() {
  const server = createServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Could not allocate a test port')
  await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
  return address.port
}

before(async () => {
  directory = await mkdtemp(path.join(tmpdir(), 'nimbus-api-test-'))
  const port = await unusedPort()
  baseUrl = `http://127.0.0.1:${port}`
  child = spawn(process.execPath, ['server/index.mjs'], {
    cwd: root,
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PORT: String(port),
      DATA_DIRECTORY: directory,
      OWNER_PASSWORD_HASH: passwordHash,
      TOKEN_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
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
  if (directory) await rm(directory, { recursive: true, force: true })
})

test('owner authentication, CSRF protection, private file routes, and honest allocation', async () => {
  const health = await fetch(`${baseUrl}/api/health`).then(response => response.json())
  assert.equal(health.status, 'ok')
  assert.equal(health.authConfigured, true)
  assert.equal(health.encryptionConfigured, true)
  assert.ok(health.providers.every(provider => provider.configured === false))

  assert.equal((await fetch(`${baseUrl}/api/bootstrap`)).status, 401)
  assert.equal((await fetch(`${baseUrl}/api/media/not-a-file/download`)).status, 401)

  const failedLogin = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ password: 'wrong password' }),
  })
  assert.equal(failedLogin.status, 401)

  const login = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ password }),
  })
  assert.equal(login.status, 200)
  const { csrfToken } = await login.json()
  const cookie = login.headers.get('set-cookie')?.split(';', 1)[0]
  assert.ok(cookie)

  const headers = { cookie, 'x-csrf-token': csrfToken }
  const bootstrap = await fetch(`${baseUrl}/api/bootstrap`, { headers }).then(response => response.json())
  assert.deepEqual(bootstrap.accounts, [])
  assert.deepEqual(bootstrap.media, [])
  assert.deepEqual(bootstrap.jobs, [])

  assert.equal((await fetch(`${baseUrl}/api/accounts/sync`, { method: 'POST', headers: { cookie, 'x-csrf-token': 'invalid' } })).status, 403)
  const planResponse = await fetch(`${baseUrl}/api/uploads/plan`, {
    method: 'POST',
    headers: { ...headers, 'content-type': 'application/json' },
    body: JSON.stringify({ files: [{ clientId: 'one', name: 'IMG_0001.JPG', size: 12, mimeType: 'image/jpeg', checksum: 'a'.repeat(64) }] }),
  })
  assert.equal(planResponse.status, 200)
  const plan = await planResponse.json()
  assert.equal(plan.jobs.length, 1)
  assert.equal(plan.jobs[0].accepted, false)
  assert.match(plan.jobs[0].error, /No connected, verified account/)

  const logout = await fetch(`${baseUrl}/api/auth/logout`, { method: 'POST', headers })
  assert.equal(logout.status, 204)
  assert.equal((await fetch(`${baseUrl}/api/bootstrap`, { headers: { cookie } })).status, 401)
})
