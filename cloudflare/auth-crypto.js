import { scryptAsync } from '@noble/hashes/scrypt.js'

const textEncoder = new TextEncoder()
const passwordIterations = 600_000
export const dummyPasswordHash = 'pbkdf2-sha256$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'

function toBase64Url(bytes) {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

function fromBase64Url(value) {
  const base64 = value.replaceAll('-', '+').replaceAll('_', '/')
  const binary = atob(base64 + '='.repeat((4 - base64.length % 4) % 4))
  return Uint8Array.from(binary, character => character.charCodeAt(0))
}

export function randomToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength)
  crypto.getRandomValues(bytes)
  return toBase64Url(bytes)
}

export async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(value))
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('')
}

function equalBytes(left, right) {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index++) difference |= left[index] ^ right[index]
  return difference === 0
}

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const key = await crypto.subtle.importKey('raw', textEncoder.encode(password), 'PBKDF2', false, ['deriveBits'])
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: passwordIterations },
    key,
    256,
  )
  return `pbkdf2-sha256$${passwordIterations}$${toBase64Url(salt)}$${toBase64Url(new Uint8Array(derived))}`
}

export async function verifyPassword(password, passwordHash) {
  if (typeof passwordHash !== 'string') return { valid: false, needsUpgrade: false }
  const parts = passwordHash.split('$')

  if (parts[0] === 'scrypt' && parts.length === 3 && /^[a-f0-9]{32}$/i.test(parts[1]) && /^[a-f0-9]{128}$/i.test(parts[2])) {
    const derived = await scryptAsync(password, parts[1], {
      N: 16_384,
      r: 8,
      p: 1,
      dkLen: 64,
      asyncTick: 1,
      maxmem: 32 * 1024 * 1024,
    })
    const actual = [...derived].map(byte => byte.toString(16).padStart(2, '0')).join('')
    return { valid: equalBytes(textEncoder.encode(actual), textEncoder.encode(parts[2].toLowerCase())), needsUpgrade: true }
  }

  if (parts[0] !== 'pbkdf2-sha256' || parts.length !== 4 ||
    !/^\d{6,7}$/.test(parts[1]) || !/^[A-Za-z0-9_-]{20,30}$/.test(parts[2]) ||
    !/^[A-Za-z0-9_-]{40,50}$/.test(parts[3])) {
    return { valid: false, needsUpgrade: false }
  }

  const iterations = Number(parts[1])
  if (!Number.isSafeInteger(iterations) || iterations < 600_000 || iterations > 1_000_000) {
    return { valid: false, needsUpgrade: false }
  }

  let salt
  let expected
  try {
    salt = fromBase64Url(parts[2])
    expected = fromBase64Url(parts[3])
  } catch {
    return { valid: false, needsUpgrade: false }
  }
  if (salt.length !== 16 || expected.length !== 32) return { valid: false, needsUpgrade: false }
  const key = await crypto.subtle.importKey('raw', textEncoder.encode(password), 'PBKDF2', false, ['deriveBits'])
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    key,
    256,
  )
  return { valid: equalBytes(new Uint8Array(derived), expected), needsUpgrade: false }
}

export function constantTimeEqual(left, right) {
  return equalBytes(textEncoder.encode(left), textEncoder.encode(right))
}

export function decodeBase64Url(value) {
  return fromBase64Url(value)
}

export function encodeBase64Url(value) {
  return toBase64Url(value)
}
