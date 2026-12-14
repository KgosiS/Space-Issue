import { authenticate, jsonResponse, rateLimit, requireCsrf } from './auth.js'
import { constantTimeEqual, randomToken, sha256Hex } from './auth-crypto.js'
import { decryptProviderToken, encryptProviderToken, hasValidEncryptionKey } from './provider-crypto.js'
import { callbackIsValid, getProviderConfig, providerName } from './provider-config.js'

const oauthStateLifetimeMs = 10 * 60 * 1000
const refreshLeewayMs = 60 * 1000

export class ProviderError extends Error {
  constructor(status, code = '') {
    super('Provider request failed')
    this.status = status
    this.code = code
  }
}

function cookieValue(request, name) {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const separator = part.indexOf('=')
    if (separator >= 0 && part.slice(0, separator).trim() === name) {
      return part.slice(separator + 1).trim()
    }
  }
  return ''
}

function cookie(name, value, request, maxAge, provider) {
  const attributes = [
    `${name}=${value}`,
    `Path=/api/oauth/${provider}/callback`,
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAge}`,
  ]
  if (new URL(request.url).protocol === 'https:') attributes.push('Secure')
  return attributes.join('; ')
}

function withCookie(response, value) {
  response.headers.append('set-cookie', value)
  return response
}

function oauthCookieName(provider) {
  return `nimbus_oauth_${provider}`
}

function appBaseUrl(request, env) {
  try {
    return new URL(env.APP_BASE_URL || new URL(request.url).origin)
  } catch {
    return new URL(request.url)
  }
}

function redirectToApp(request, env, resultType, resultValue) {
  const destination = appBaseUrl(request, env)
  destination.searchParams.set(resultType, resultValue)
  return new Response(null, {
    status: 302,
    headers: { 'cache-control': 'no-store', location: destination.toString() },
  })
}

function clearOAuthCookie(response, provider, request) {
  return withCookie(response, cookie(oauthCookieName(provider), '', request, 0, provider))
}

async function parseJson(request) {
  const declaredLength = Number(request.headers.get('content-length') ?? 0)
  if (declaredLength > 16_384) return null
  const text = await request.text()
  if (text.length > 16_384) return null
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

function configIsReady(provider, env) {
  const config = getProviderConfig(provider, env)
  return Boolean(config?.clientId && config.clientSecret && config.redirectUri && hasValidEncryptionKey(env))
}

export async function providerJson(url, init = {}) {
  let response
  try {
    response = await fetch(url, { ...init, signal: AbortSignal.timeout(10_000) })
  } catch {
    throw new ProviderError(502)
  }
  let body = {}
  try {
    const text = await response.text()
    if (text) body = JSON.parse(text)
  } catch {
    if (response.ok) throw new ProviderError(502)
  }
  if (!response.ok) {
    throw new ProviderError(
      response.status,
      typeof body?.error === 'string' ? body.error : '',
    )
  }
  return { response, body }
}

function tokenExpiry(tokenBody) {
  const seconds = Number(tokenBody.expires_in)
  return Date.now() + (Number.isFinite(seconds) && seconds > 0 ? seconds : 3600) * 1000
}

async function exchangeCode(provider, code, env) {
  const config = getProviderConfig(provider, env)
  const form = new URLSearchParams({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    redirect_uri: config.redirectUri,
    code,
    grant_type: 'authorization_code',
  })
  const { body } = await providerJson(config.tokenUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form,
  })
  if (typeof body?.access_token !== 'string' || !body.access_token) throw new ProviderError(502)
  return { ...body, expires_at: tokenExpiry(body) }
}

async function providerProfile(provider, token) {
  const authorization = { authorization: `Bearer ${token.access_token}` }
  if (provider === 'google') {
    const [identity, about] = await Promise.all([
      providerJson('https://www.googleapis.com/oauth2/v2/userinfo', { headers: authorization }),
      providerJson('https://www.googleapis.com/drive/v3/about?fields=user(displayName,emailAddress),storageQuota(limit,usage)', { headers: authorization }),
    ])
    const total = Number(about.body.storageQuota?.limit)
    const used = Number(about.body.storageQuota?.usage ?? 0)
    return {
      providerUserId: identity.body.id,
      email: identity.body.email,
      displayName: identity.body.name ?? about.body.user?.displayName ?? null,
      storageTotal: Number.isFinite(total) && total > 0 ? total : null,
      storageUsed: Number.isFinite(used) ? used : null,
      storageAvailable: Number.isFinite(total) && total > 0 && Number.isFinite(used) ? Math.max(0, total - used) : null,
    }
  }
  if (provider === 'onedrive') {
    const [user, drive] = await Promise.all([
      providerJson('https://graph.microsoft.com/v1.0/me?$select=id,displayName,mail,userPrincipalName', { headers: authorization }),
      providerJson('https://graph.microsoft.com/v1.0/me/drive?$select=quota', { headers: authorization }),
    ])
    const total = Number(drive.body.quota?.total)
    const used = Number(drive.body.quota?.used ?? 0)
    return {
      providerUserId: user.body.id,
      email: user.body.mail ?? user.body.userPrincipalName,
      displayName: user.body.displayName ?? null,
      storageTotal: Number.isFinite(total) && total > 0 ? total : null,
      storageUsed: Number.isFinite(used) ? used : null,
      storageAvailable: Number.isFinite(total) && total > 0 && Number.isFinite(used) ? Math.max(0, total - used) : null,
    }
  }

  const [account, usage] = await Promise.all([
    providerJson('https://api.dropboxapi.com/2/users/get_current_account', {
      method: 'POST',
      headers: { ...authorization, 'content-type': 'application/json' },
      body: 'null',
    }),
    providerJson('https://api.dropboxapi.com/2/users/get_space_usage', {
      method: 'POST',
      headers: { ...authorization, 'content-type': 'application/json' },
      body: 'null',
    }),
  ])
  const allocation = usage.body.allocation
  const total = allocation?.['.tag'] === 'individual' ? Number(allocation.allocated) : null
  const used = Number(usage.body.used ?? 0)
  return {
    providerUserId: account.body.account_id,
    email: account.body.email,
    displayName: account.body.name?.display_name ?? null,
    storageTotal: Number.isFinite(total) && total > 0 ? total : null,
    storageUsed: Number.isFinite(used) ? used : null,
    storageAvailable: Number.isFinite(total) && total > 0 && Number.isFinite(used) ? Math.max(0, total - used) : null,
  }
}

function validProfile(profile) {
  return typeof profile.providerUserId === 'string' && profile.providerUserId.length > 0 &&
    typeof profile.email === 'string' && profile.email.length > 0
}

async function startOAuth(request, env, provider) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  if (!await requireCsrf(request, auth.session)) return jsonResponse(403, { error: 'CSRF validation failed' })
  if (!configIsReady(provider, env)) return jsonResponse(503, { error: `${providerName(provider)} is not configured` })
  if (!callbackIsValid(provider, env, request.url)) {
    return jsonResponse(503, { error: `${providerName(provider)} callback URL is not configured for this application origin` })
  }

  const config = getProviderConfig(provider, env)
  const state = randomToken()
  const now = Date.now()
  const stateHash = await sha256Hex(state)
  await env.DB.prepare('DELETE FROM oauth_states WHERE expires_at<=?').bind(now).run()
  await env.DB.prepare(`
    INSERT INTO oauth_states(state, provider, user_id, expires_at) VALUES (?, ?, ?, ?)
  `).bind(stateHash, provider, auth.user.id, now + oauthStateLifetimeMs).run()

  const authorization = new URL(config.authorizationUrl)
  authorization.searchParams.set('client_id', config.clientId)
  authorization.searchParams.set('redirect_uri', config.redirectUri)
  authorization.searchParams.set('response_type', 'code')
  authorization.searchParams.set('scope', config.scopes.join(' '))
  authorization.searchParams.set('state', state)
  if (provider === 'google') {
    authorization.searchParams.set('access_type', 'offline')
    authorization.searchParams.set('prompt', 'consent')
  } else if (provider === 'dropbox') {
    authorization.searchParams.set('token_access_type', 'offline')
  }
  const response = jsonResponse(200, { authorizationUrl: authorization.toString() })
  return withCookie(response, cookie(oauthCookieName(provider), state, request, 600, provider))
}

async function completeOAuth(request, env, provider) {
  const url = new URL(request.url)
  const state = url.searchParams.get('state') ?? ''
  const cookieState = cookieValue(request, oauthCookieName(provider))
  if (!state || !cookieState || !constantTimeEqual(state, cookieState)) {
    return clearOAuthCookie(redirectToApp(request, env, 'storage_error', 'invalid_state'), provider, request)
  }

  const auth = await authenticate(request, env)
  if (auth.response) {
    return clearOAuthCookie(redirectToApp(request, env, 'storage_error', 'login_required'), provider, request)
  }

  const stateHash = await sha256Hex(state)
  const saved = await env.DB.prepare(`
    DELETE FROM oauth_states WHERE state=? AND provider=? AND user_id=?
    RETURNING user_id, expires_at
  `).bind(stateHash, provider, auth.user.id).first()
  if (!saved || saved.expires_at <= Date.now()) {
    return clearOAuthCookie(redirectToApp(request, env, 'storage_error', 'invalid_state'), provider, request)
  }
  if (url.searchParams.has('error')) {
    return clearOAuthCookie(redirectToApp(request, env, 'storage_error', 'cancelled'), provider, request)
  }
  const code = url.searchParams.get('code')
  if (!code || code.length > 4096 || !configIsReady(provider, env) ||
    !callbackIsValid(provider, env, request.url)) {
    return clearOAuthCookie(redirectToApp(request, env, 'storage_error', 'provider_failed'), provider, request)
  }

  try {
    const received = await exchangeCode(provider, code, env)
    const profile = await providerProfile(provider, received)
    if (!validProfile(profile)) throw new ProviderError(502)
    const savedAccount = await env.DB.prepare(`
      SELECT id, token_data FROM accounts
      WHERE user_id=? AND provider=? AND provider_user_id=?
    `).bind(auth.user.id, provider, profile.providerUserId).first()
    const previous = savedAccount
      ? await decryptProviderToken(savedAccount.token_data, env.TOKEN_ENCRYPTION_KEY)
      : null
    const token = {
      ...(previous ?? {}),
      ...received,
      refresh_token: received.refresh_token ?? previous?.refresh_token,
    }
    if (!token.refresh_token) throw new ProviderError(400)
    const encrypted = await encryptProviderToken(token, env.TOKEN_ENCRYPTION_KEY)
    const accountId = savedAccount?.id ?? randomToken(16)
    const now = Date.now()
    await env.DB.prepare(`
      INSERT INTO accounts (
        id, user_id, provider, provider_user_id, email, display_name, token_data,
        storage_total, storage_used, storage_available, last_synced_at, status
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'connected')
      ON CONFLICT(user_id, provider, provider_user_id) DO UPDATE SET
        email=excluded.email, display_name=excluded.display_name, token_data=excluded.token_data,
        storage_total=excluded.storage_total, storage_used=excluded.storage_used,
        storage_available=excluded.storage_available, last_synced_at=excluded.last_synced_at,
        status='connected'
    `).bind(
      accountId, auth.user.id, provider, profile.providerUserId, profile.email,
      profile.displayName, encrypted, profile.storageTotal, profile.storageUsed,
      profile.storageAvailable, now,
    ).run()
    return clearOAuthCookie(
      redirectToApp(request, env, 'storage_connected', provider),
      provider,
      request,
    )
  } catch {
    console.error('Storage provider connection failed')
    return clearOAuthCookie(redirectToApp(request, env, 'storage_error', 'provider_failed'), provider, request)
  }
}

export async function getAccount(userId, accountId, env) {
  return env.DB.prepare('SELECT * FROM accounts WHERE user_id=? AND id=?')
    .bind(userId, accountId).first()
}

export async function markAccountStatus(account, env, status) {
  await env.DB.prepare('UPDATE accounts SET status=? WHERE user_id=? AND id=?')
    .bind(status, account.user_id, account.id).run()
  if (status === 'reconnect_required') {
    await env.DB.prepare(`
      UPDATE user_preferences SET default_account_id=NULL, updated_at=?
      WHERE user_id=? AND default_account_id=?
    `).bind(Date.now(), account.user_id, account.id).run()
  }
}

export async function refreshAccessToken(account, env) {
  const config = getProviderConfig(account.provider, env)
  if (!config || !config.clientId || !config.clientSecret) throw new ProviderError(503)
  let token
  try {
    token = await decryptProviderToken(account.token_data, env.TOKEN_ENCRYPTION_KEY)
  } catch {
    throw new ProviderError(500)
  }
  const expiresAt = Number(token.expires_at)
  if (typeof token.access_token === 'string' && token.access_token &&
    Number.isFinite(expiresAt) && expiresAt > Date.now() + refreshLeewayMs) {
    return token
  }
  if (typeof token.refresh_token !== 'string' || !token.refresh_token) {
    await markAccountStatus(account, env, 'reconnect_required')
    throw new ProviderError(401, 'invalid_grant')
  }

  const form = new URLSearchParams({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    refresh_token: token.refresh_token,
    grant_type: 'refresh_token',
  })
  let refreshed
  try {
    ({ body: refreshed } = await providerJson(config.tokenUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: form,
    }))
  } catch (error) {
    if (error instanceof ProviderError && error.code === 'invalid_grant') {
      await markAccountStatus(account, env, 'reconnect_required')
    }
    if (error instanceof ProviderError && error.code === 'invalid_client') {
      throw new ProviderError(503, 'provider_configuration')
    }
    throw error
  }
  if (typeof refreshed.access_token !== 'string' || !refreshed.access_token) throw new ProviderError(502)
  const updated = {
    ...token,
    ...refreshed,
    refresh_token: refreshed.refresh_token ?? token.refresh_token,
    expires_at: tokenExpiry(refreshed),
  }
  const encrypted = await encryptProviderToken(updated, env.TOKEN_ENCRYPTION_KEY)
  await env.DB.prepare('UPDATE accounts SET token_data=?, status=? WHERE user_id=? AND id=?')
    .bind(encrypted, 'connected', account.user_id, account.id).run()
  account.token_data = encrypted
  account.status = 'connected'
  return updated
}

function publicAccount(account) {
  return {
    id: account.id,
    provider: account.provider,
    providerName: providerName(account.provider),
    email: account.email,
    displayName: account.display_name,
    storageTotal: account.storage_total,
    storageUsed: account.storage_used,
    storageAvailable: account.storage_available,
    lastSyncedAt: account.last_synced_at,
    status: account.status,
    figuresVerified: Boolean(account.last_synced_at) && account.status === 'connected',
  }
}

async function syncAccounts(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  if (!await requireCsrf(request, auth.session)) return jsonResponse(403, { error: 'CSRF validation failed' })
  const result = await env.DB.prepare('SELECT * FROM accounts WHERE user_id=? ORDER BY provider, email')
    .bind(auth.user.id).all()
  const accounts = await Promise.all(result.results.map(async account => {
    try {
      const token = await refreshAccessToken(account, env)
      const profile = await providerProfile(account.provider, token)
      if (!validProfile(profile)) throw new ProviderError(502)
      await env.DB.prepare(`
        UPDATE accounts SET email=?, display_name=?, storage_total=?, storage_used=?,
          storage_available=?, last_synced_at=?, status='connected'
        WHERE user_id=? AND id=?
      `).bind(
        profile.email, profile.displayName, profile.storageTotal, profile.storageUsed,
        profile.storageAvailable, Date.now(), auth.user.id, account.id,
      ).run()
      return publicAccount({
        ...account,
        email: profile.email,
        display_name: profile.displayName,
        storage_total: profile.storageTotal,
        storage_used: profile.storageUsed,
        storage_available: profile.storageAvailable,
        last_synced_at: Date.now(),
        status: 'connected',
      })
    } catch (error) {
      const status = error instanceof ProviderError && (error.status === 401 || error.status === 403)
        ? 'reconnect_required'
        : 'sync_error'
      await markAccountStatus(account, env, status)
      return publicAccount({ ...account, status })
    }
  }))
  return jsonResponse(200, { accounts })
}

async function disconnectAccount(request, env, accountId) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  if (!await requireCsrf(request, auth.session)) return jsonResponse(403, { error: 'CSRF validation failed' })
  const result = await env.DB.prepare('DELETE FROM accounts WHERE user_id=? AND id=?')
    .bind(auth.user.id, accountId).run()
  if (!result.meta?.changes) return jsonResponse(404, { error: 'Storage account not found' })
  return new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } })
}

async function setDefaultDestination(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  if (!await requireCsrf(request, auth.session)) return jsonResponse(403, { error: 'CSRF validation failed' })
  const body = await parseJson(request)
  const accountId = body?.accountId
  if (accountId !== null && (typeof accountId !== 'string' || !accountId || accountId.length > 128)) {
    return jsonResponse(400, { error: 'Choose a connected storage account or clear the default' })
  }
  if (accountId !== null) {
    const account = await env.DB.prepare('SELECT status FROM accounts WHERE user_id=? AND id=?')
      .bind(auth.user.id, accountId).first()
    if (!account) return jsonResponse(400, { error: 'Storage account is not connected to this user' })
    if (account.status !== 'connected') return jsonResponse(409, { error: 'Reconnect this storage account before selecting it' })
  }
  const now = Date.now()
  await env.DB.prepare(`
    INSERT INTO user_preferences(user_id, default_account_id, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET default_account_id=excluded.default_account_id, updated_at=excluded.updated_at
  `).bind(auth.user.id, accountId, now).run()
  return jsonResponse(200, { defaultUploadAccountId: accountId })
}

export async function handleProviderRequest(request, env) {
  const { pathname } = new URL(request.url)
  const { method } = request
  const oauthMatch = pathname.match(/^\/api\/oauth\/(google|onedrive|dropbox)\/(start|callback)$/)
  if (oauthMatch) {
    const [, provider, action] = oauthMatch
    if (method !== (action === 'start' ? 'POST' : 'GET')) {
      return jsonResponse(405, { error: 'Method not allowed' })
    }
    const limited = await rateLimit(request, env, action === 'start' ? 10 : 20,
      action === 'start' ? 15 * 60 * 1000 : 60 * 60 * 1000, `oauth:${provider}:${action}`)
    if (limited) return limited
    return action === 'start'
      ? startOAuth(request, env, provider)
      : completeOAuth(request, env, provider)
  }

  if (pathname === '/api/accounts/sync') {
    if (method !== 'POST') return jsonResponse(405, { error: 'Method not allowed' })
    const limited = await rateLimit(request, env, 10, 15 * 60 * 1000, 'accounts:sync')
    return limited ?? syncAccounts(request, env)
  }

  const accountMatch = pathname.match(/^\/api\/accounts\/([^/]+)$/)
  if (accountMatch) {
    if (method !== 'DELETE') return jsonResponse(405, { error: 'Method not allowed' })
    let accountId
    try {
      accountId = decodeURIComponent(accountMatch[1])
    } catch {
      return jsonResponse(400, { error: 'Storage account ID is invalid' })
    }
    const limited = await rateLimit(request, env, 5, 60 * 60 * 1000, 'accounts:disconnect')
    return limited ?? disconnectAccount(request, env, accountId)
  }

  if (pathname === '/api/preferences/upload-destination') {
    if (method !== 'PUT') return jsonResponse(405, { error: 'Method not allowed' })
    const limited = await rateLimit(request, env, 30, 60 * 60 * 1000, 'preferences:upload-destination')
    return limited ?? setDefaultDestination(request, env)
  }

  const knownPath = /^\/api\/oauth\/(google|onedrive|dropbox)\/(start|callback)$/.test(pathname) ||
    pathname === '/api/accounts/sync' ||
    /^\/api\/accounts\/[^/]+$/.test(pathname) ||
    pathname === '/api/preferences/upload-destination'
  return knownPath ? jsonResponse(405, { error: 'Method not allowed' }) : null
}
