const encoder = new TextEncoder()
const decoder = new TextDecoder()
const base64Pattern = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

function decodeKey(value) {
  if (typeof value !== 'string' || !base64Pattern.test(value)) {
    throw new Error('Provider token encryption key is invalid')
  }
  const bytes = Uint8Array.from(atob(value), character => character.charCodeAt(0))
  if (bytes.length !== 32) throw new Error('Provider token encryption key is invalid')
  return bytes
}

function encodeBase64(bytes) {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function decodeBase64(value) {
  if (typeof value !== 'string' || !base64Pattern.test(value)) {
    throw new Error('Encrypted provider token is invalid')
  }
  return Uint8Array.from(atob(value), character => character.charCodeAt(0))
}

async function importEncryptionKey(value, usage) {
  return crypto.subtle.importKey('raw', decodeKey(value), 'AES-GCM', false, [usage])
}

export function hasValidEncryptionKey(env) {
  try {
    decodeKey(env?.TOKEN_ENCRYPTION_KEY)
    return true
  } catch {
    return false
  }
}

export async function encryptProviderToken(value, keyValue) {
  const key = await importEncryptionKey(keyValue, 'encrypt')
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ciphertextAndTag = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    key,
    encoder.encode(JSON.stringify(value)),
  ))
  const ciphertext = ciphertextAndTag.slice(0, -16)
  const tag = ciphertextAndTag.slice(-16)
  return [iv, tag, ciphertext].map(encodeBase64).join('.')
}

export async function decryptProviderToken(value, keyValue) {
  if (typeof value !== 'string') throw new Error('Encrypted provider token is invalid')
  const parts = value.split('.')
  if (parts.length !== 3) throw new Error('Encrypted provider token is invalid')
  const [iv, tag, ciphertext] = parts.map(decodeBase64)
  if (iv.length !== 12 || tag.length !== 16) throw new Error('Encrypted provider token is invalid')
  const key = await importEncryptionKey(keyValue, 'decrypt')
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    key,
    new Uint8Array([...ciphertext, ...tag]),
  )
  return JSON.parse(decoder.decode(plaintext))
}
