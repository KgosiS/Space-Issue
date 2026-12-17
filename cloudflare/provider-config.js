import { hasValidEncryptionKey } from './provider-crypto.js'

const definitions = {
  google: {
    name: 'Google Drive',
    clientIdName: 'GOOGLE_CLIENT_ID',
    clientSecretName: 'GOOGLE_CLIENT_SECRET',
    redirectUriName: 'GOOGLE_REDIRECT_URI',
    authorizationUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    scopes: [
      'https://www.googleapis.com/auth/drive.file',
      'https://www.googleapis.com/auth/drive.metadata.readonly',
      'https://www.googleapis.com/auth/userinfo.email',
    ],
    maxFileBytes: 5 * 1024 ** 4,
  },
  onedrive: {
    name: 'Microsoft OneDrive',
    clientIdName: 'MICROSOFT_CLIENT_ID',
    clientSecretName: 'MICROSOFT_CLIENT_SECRET',
    redirectUriName: 'MICROSOFT_REDIRECT_URI',
    authorizationUrl: 'https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize',
    tokenUrl: 'https://login.microsoftonline.com/consumers/oauth2/v2.0/token',
    scopes: ['offline_access', 'User.Read', 'Files.ReadWrite'],
    maxFileBytes: 250 * 1024 ** 3,
  },
  dropbox: {
    name: 'Dropbox',
    clientIdName: 'DROPBOX_CLIENT_ID',
    clientSecretName: 'DROPBOX_CLIENT_SECRET',
    redirectUriName: 'DROPBOX_REDIRECT_URI',
    authorizationUrl: 'https://www.dropbox.com/oauth2/authorize',
    tokenUrl: 'https://api.dropboxapi.com/oauth2/token',
    scopes: ['account_info.read', 'files.content.write', 'files.metadata.read'],
    maxFileBytes: 350 * 1024 ** 3,
  },
}

const disabledProviders = new Set(['dropbox'])

export function providerEnabled(provider) {
  return !disabledProviders.has(provider)
}

export function getProviderConfig(provider, env) {
  const definition = definitions[provider]
  if (!definition) return null
  return {
    ...definition,
    clientId: env[definition.clientIdName],
    clientSecret: env[definition.clientSecretName],
    redirectUri: env[definition.redirectUriName],
  }
}

export function providerName(provider) {
  return definitions[provider]?.name ?? provider
}

export function providerSummary(env) {
  const encryptionConfigured = hasValidEncryptionKey(env)
  return Object.entries(definitions).map(([id, definition]) => {
    const config = getProviderConfig(id, env)
    const enabled = providerEnabled(id)
    return {
      id,
      name: definition.name,
      enabled,
      configured: enabled && Boolean(config.clientId && config.clientSecret && config.redirectUri && encryptionConfigured),
    }
  })
}

export function callbackIsValid(provider, env, requestUrl) {
  const config = getProviderConfig(provider, env)
  if (!config?.redirectUri) return false
  try {
    const configured = new URL(config.redirectUri)
    const request = new URL(requestUrl)
    const secureOrigin = configured.protocol === 'https:' ||
      (configured.protocol === 'http:' && configured.hostname === 'localhost')
    return secureOrigin &&
      configured.origin === request.origin &&
      configured.pathname === `/api/oauth/${provider}/callback` &&
      configured.search === '' &&
      configured.hash === ''
  } catch {
    return false
  }
}
