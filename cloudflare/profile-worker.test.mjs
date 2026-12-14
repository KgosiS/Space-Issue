import assert from 'node:assert/strict'
import { test } from 'node:test'
import worker from './profile-worker.js'

const token = 'isolated-profile-test-token-that-is-not-a-secret'
const env = { PROFILE_TEST_TOKEN: token }

test('profiling endpoints are hidden without the temporary bearer token', async () => {
  for (const pathname of [
    '/profile/pbkdf2',
    '/profile/scrypt',
    '/profile/aes-gcm',
    '/profile/recovery-code',
  ]) {
    const response = await worker.fetch(new Request(`https://profile.example.test${pathname}`, {
      method: 'POST',
    }), env)
    assert.equal(response.status, 404)
    assert.deepEqual(await response.json(), { error: 'Not found' })
  }
})

test('profiling endpoints reject non-POST requests and invalid tokens', async () => {
  const get = await worker.fetch(new Request('https://profile.example.test/profile/pbkdf2'), env)
  assert.equal(get.status, 404)

  const unauthorized = await worker.fetch(new Request('https://profile.example.test/profile/pbkdf2', {
    method: 'POST',
    headers: { authorization: 'Bearer invalid' },
  }), env)
  assert.equal(unauthorized.status, 404)
})

test('authorized profiling operations verify fixtures and disclose only elapsed time', async () => {
  for (const pathname of [
    '/profile/pbkdf2',
    '/profile/scrypt',
    '/profile/aes-gcm',
    '/profile/recovery-code',
  ]) {
    const response = await worker.fetch(new Request(`https://profile.example.test${pathname}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}` },
    }), env)
    assert.equal(response.status, 200)
    const result = await response.json()
    assert.deepEqual(Object.keys(result).sort(), ['elapsedMs', 'operation', 'verified'])
    assert.equal(result.verified, true)
    assert.equal(result.operation, pathname.slice('/profile/'.length))
    assert.ok(Number.isFinite(result.elapsedMs) && result.elapsedMs >= 0)
    assert.doesNotMatch(JSON.stringify(result), /fixture|synthetic|token|password|hash/i)
  }
})
