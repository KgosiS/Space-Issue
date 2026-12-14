import { constantTimeEqual, sha256Hex, verifyPassword } from './auth-crypto.js'
import { decryptProviderToken, encryptProviderToken } from './provider-crypto.js'

const pbkdf2Fixture = {
  password: 'tlotlang-isolated-profile-fixture',
  hash: 'pbkdf2-sha256$600000$ABEiM0RVZneImaq7zN3u_w$Gewni_NzvfXGTwwDbALbxcLB1eHM1EBe0IU93mTXR5g',
}
const scryptFixture = {
  password: 'tlotlang-isolated-profile-fixture',
  hash: 'scrypt$00112233445566778899aabbccddeeff$8e536e6a516da64b2c717d75362cdcbfc7983968dcad58496ade18e2c496797e0d7064214fe1673089ac30b05b8d86a7c4e363e7db3c7470b252c64af37dbc37',
}
const recoveryFixture = {
  code: 'isolated-recovery-code-fixture',
  hash: '74050f500842bc69bbdfb0b5f15ca3a409633b61ae977b435ac5739c732103e7',
}
const encryptionKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
const operations = {
  '/profile/pbkdf2': async () => {
    const result = await verifyPassword(pbkdf2Fixture.password, pbkdf2Fixture.hash)
    if (!result.valid || result.needsUpgrade) throw new Error('PBKDF2 fixture verification failed')
  },
  '/profile/scrypt': async () => {
    const result = await verifyPassword(scryptFixture.password, scryptFixture.hash)
    if (!result.valid || !result.needsUpgrade) throw new Error('Scrypt fixture verification failed')
  },
  '/profile/aes-gcm': async () => {
    const fixture = { access_token: 'synthetic-profile-only', refresh_token: 'not-a-real-credential' }
    const ciphertext = await encryptProviderToken(fixture, encryptionKey)
    const decrypted = await decryptProviderToken(ciphertext, encryptionKey)
    if (JSON.stringify(decrypted) !== JSON.stringify(fixture)) {
      throw new Error('AES-GCM fixture verification failed')
    }
  },
  '/profile/recovery-code': async () => {
    const digest = await sha256Hex(recoveryFixture.code)
    if (!constantTimeEqual(digest, recoveryFixture.hash)) {
      throw new Error('Recovery-code fixture verification failed')
    }
  },
}

function jsonResponse(status, body) {
  return Response.json(body, {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'none'",
      'x-content-type-options': 'nosniff',
    },
  })
}

export default {
  async fetch(request, env) {
    const operation = operations[new URL(request.url).pathname]
    if (!operation || request.method !== 'POST') return jsonResponse(404, { error: 'Not found' })

    const configuredToken = env?.PROFILE_TEST_TOKEN
    const suppliedToken = request.headers.get('authorization')?.match(/^Bearer (.+)$/)?.[1] ?? ''
    if (typeof configuredToken !== 'string' || configuredToken.length < 32 ||
      !constantTimeEqual(suppliedToken, configuredToken)) {
      return jsonResponse(404, { error: 'Not found' })
    }

    const startedAt = performance.now()
    try {
      await operation()
    } catch {
      return jsonResponse(500, { error: 'Profile operation failed' })
    }
    return jsonResponse(200, {
      operation: new URL(request.url).pathname.slice('/profile/'.length),
      elapsedMs: Number((performance.now() - startedAt).toFixed(3)),
      verified: true,
    })
  },
}
