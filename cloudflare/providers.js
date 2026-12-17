import { authenticate, jsonResponse, rateLimit, requireCsrf } from './auth.js'
import { constantTimeEqual, randomToken, sha256Hex } from './auth-crypto.js'
import { decryptProviderToken, encryptProviderToken, hasValidEncryptionKey } from './provider-crypto.js'
import { callbackIsValid, getProviderConfig, providerEnabled, providerName } from './provider-config.js'

const oauthStateLifetimeMs = 10 * 60 * 1000
const refreshLeewayMs = 60 * 1000

export class ProviderError extends Error {
  constructor(status, code = '', details = null) {
    super('Provider request failed')
    this.status = status
    this.code = code
    this.details = details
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
  return providerEnabled(provider) &&
    Boolean(config?.clientId && config.clientSecret && config.redirectUri && hasValidEncryptionKey(env))
}

export async function providerJson(url, init = {}, timeoutMs = 10_000) {
  let response
  try {
    response = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) })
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
    const errorCode = typeof body?.error === 'string'
      ? body.error
      : typeof body?.error?.['.tag'] === 'string' ? body.error['.tag'] : ''
    throw new ProviderError(
      response.status,
      errorCode,
      body,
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
  if (!providerEnabled(provider)) return jsonResponse(503, { error: `${providerName(provider)} is temporarily disabled` })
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
  if (!providerEnabled(provider)) {
    return clearOAuthCookie(redirectToApp(request, env, 'storage_error', 'provider_failed'), provider, request)
  }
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
    filesSyncStatus: account.files_sync_status ?? 'pending',
    filesSyncedAt: account.files_synced_at ?? null,
    filesSyncError: account.files_sync_error ?? null,
    status: account.status,
    figuresVerified: Boolean(account.last_synced_at) && account.status === 'connected',
  }
}

function validProviderItem(item, provider) {
  const isFolder = provider === 'google'
    ? item.mimeType === 'application/vnd.google-apps.folder'
    : provider === 'onedrive' ? Boolean(item.folder) : item['.tag'] === 'folder'
  let mimeType = provider === 'google'
    ? item.mimeType
    : provider === 'onedrive' ? item.file?.mimeType : item.mime_type
  const id = provider === 'dropbox' ? item.id ?? item.path_lower : item.id
  if (typeof id !== 'string' || !id || id.length > 2048) return null
  if (item.removed || item.deleted || item.trashed || item['.tag'] === 'deleted') {
    return { id, deleted: true }
  }
  if (provider === 'dropbox' && !isFolder) {
    const extension = item.name?.split('.').pop()?.toLowerCase()
    mimeType = ({
      heic: 'image/heic',
      heif: 'image/heif',
      jpg: 'image/jpeg',
      jpeg: 'image/jpeg',
      png: 'image/png',
      mov: 'video/quicktime',
      mp4: 'video/mp4',
    })[extension] ?? ''
  }
  if (!isFolder && !(typeof mimeType === 'string' &&
    (mimeType.startsWith('image/') || mimeType.startsWith('video/')))) return null
  const size = isFolder ? 0 : Number(provider === 'onedrive' ? item.size : item.size ?? item.size_bytes ?? 0)
  if (!Number.isSafeInteger(size) || size < 0) return null
  let folderPath = '/'
  let folderId = null
  let checksum = null
  let checksumType = null
  let modifiedAt = null
  if (provider === 'google') {
    folderId = item.parents?.[0] ?? null
    checksum = item.md5Checksum ?? null
    checksumType = checksum ? 'md5' : null
    modifiedAt = Date.parse(item.modifiedTime) || null
  } else if (provider === 'onedrive') {
    folderId = item.parentReference?.id ?? null
    folderPath = item.parentReference?.path?.replace(/^.*root:/, '') || '/'
    checksum = item.file?.hashes?.sha256Hash ?? item.file?.hashes?.sha1Hash ?? null
    checksumType = item.file?.hashes?.sha256Hash ? 'sha256' : checksum ? 'sha1' : null
    modifiedAt = Date.parse(item.lastModifiedDateTime) || null
  } else {
    const path = item.path_display ?? item.path_lower ?? '/'
    folderPath = isFolder ? path : path.slice(0, Math.max(0, path.lastIndexOf('/'))) || '/'
    checksum = item.content_hash ?? null
    checksumType = checksum ? 'dropbox_content_hash' : null
    modifiedAt = Date.parse(item.server_modified) || null
  }
  return {
    id,
    name: item.name,
    mimeType: isFolder ? 'application/vnd.google-apps.folder' : mimeType,
    size,
    folderId,
    folderPath: typeof folderPath === 'string' ? folderPath.slice(0, 2048) : '/',
    checksum,
    checksumType,
    modifiedAt,
    isFolder,
  }
}

function decodeFileSyncCursor(cursor) {
  if (!cursor) return null
  try {
    const value = JSON.parse(cursor)
    return value && typeof value === 'object' ? value : null
  } catch {
    return null
  }
}

async function fetchProviderFilePage(account, token) {
  const authorization = { authorization: `Bearer ${token.access_token}` }
  const cursor = decodeFileSyncCursor(account.files_sync_cursor)
  if (account.provider === 'google') {
    if (cursor?.kind === 'google-changes') {
      const params = new URLSearchParams({
        pageToken: cursor.pageToken ?? cursor.startToken,
        fields: 'nextPageToken,newStartPageToken,changes(fileId,removed,file(id,name,mimeType,size,modifiedTime,md5Checksum,parents,trashed))',
        pageSize: '1000',
      })
      const { body } = await providerJson(`https://www.googleapis.com/drive/v3/changes?${params}`, {
        headers: authorization,
      })
      const next = body.nextPageToken
        ? { kind: 'google-changes', startToken: cursor.startToken, pageToken: body.nextPageToken }
        : { kind: 'google-changes', startToken: body.newStartPageToken ?? cursor.startToken }
      return {
        items: (body.changes ?? []).map(change => change.file
          ? { ...change.file, removed: change.removed }
          : { id: change.fileId, removed: true }),
        cursor: JSON.stringify(next),
        inProgress: Boolean(body.nextPageToken),
      }
    }

    let startToken = cursor?.kind === 'google-initial' ? cursor.startToken : ''
    if (!startToken) {
      const { body } = await providerJson(
        'https://www.googleapis.com/drive/v3/changes/startPageToken?fields=startPageToken',
        { headers: authorization },
      )
      if (typeof body.startPageToken !== 'string') throw new ProviderError(502)
      startToken = body.startPageToken
    }
    const params = new URLSearchParams({
      q: "trashed=false and (mimeType='application/vnd.google-apps.folder' or mimeType contains 'image/' or mimeType contains 'video/')",
      pageSize: '1000',
      fields: 'nextPageToken,files(id,name,mimeType,size,modifiedTime,md5Checksum,parents,trashed)',
      orderBy: 'folder,name',
    })
    if (cursor?.kind === 'google-initial' && cursor.pageToken) params.set('pageToken', cursor.pageToken)
    const { body } = await providerJson(`https://www.googleapis.com/drive/v3/files?${params}`, {
      headers: authorization,
    })
    const next = body.nextPageToken
      ? { kind: 'google-initial', startToken, pageToken: body.nextPageToken }
      : { kind: 'google-changes', startToken }
    return {
      items: body.files ?? [],
      cursor: JSON.stringify(next),
      inProgress: Boolean(body.nextPageToken),
    }
  }

  if (account.provider === 'onedrive') {
    const url = cursor?.kind === 'onedrive' && cursor.url
      ? cursor.url
      : 'https://graph.microsoft.com/v1.0/me/drive/root/delta?$select=id,name,size,file,folder,parentReference,lastModifiedDateTime,deleted'
    const parsedUrl = new URL(url)
    if (parsedUrl.protocol !== 'https:' || parsedUrl.hostname !== 'graph.microsoft.com' ||
      !parsedUrl.pathname.includes('/drive/root/delta')) throw new ProviderError(502)
    const { body } = await providerJson(parsedUrl.toString(), { headers: authorization })
    const nextLink = body['@odata.nextLink']
    const deltaLink = body['@odata.deltaLink']
    const nextUrl = nextLink ?? deltaLink ?? null
    return {
      items: body.value ?? [],
      cursor: nextUrl ? JSON.stringify({ kind: 'onedrive', url: nextUrl }) : null,
      inProgress: Boolean(nextLink),
    }
  }

  if (account.provider === 'dropbox') {
    const endpoint = cursor?.kind === 'dropbox' && cursor.cursor
      ? 'https://api.dropboxapi.com/2/files/list_folder/continue'
      : 'https://api.dropboxapi.com/2/files/list_folder'
    const body = cursor?.kind === 'dropbox' && cursor.cursor
      ? { cursor: cursor.cursor }
      : { path: '', recursive: true, include_deleted: true, include_mounted_folders: true, limit: 2000 }
    const { body: result } = await providerJson(endpoint, {
      method: 'POST',
      headers: { ...authorization, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
    const nextCursor = typeof result.cursor === 'string' ? result.cursor : null
    return {
      items: result.entries ?? [],
      cursor: nextCursor ? JSON.stringify({ kind: 'dropbox', cursor: nextCursor }) : null,
      inProgress: result.has_more === true,
    }
  }
  throw new ProviderError(400)
}

async function saveProviderFilePage(account, page, env) {
  const statements = []
  for (const rawItem of page.items) {
    const item = validProviderItem(rawItem, account.provider)
    if (!item) continue
    if (item.deleted) {
      statements.push(env.DB.prepare(`
        UPDATE provider_files SET is_deleted=1, indexed_at=?
        WHERE user_id=? AND account_id=? AND provider_file_id=?
      `).bind(Date.now(), account.user_id, account.id, item.id))
      continue
    }
    if (typeof item.name !== 'string' || !item.name || item.name.length > 1024 ||
      typeof item.mimeType !== 'string' || item.mimeType.length > 255) continue
    statements.push(env.DB.prepare(`
      INSERT INTO provider_files(
        id, user_id, account_id, provider, provider_file_id, name, mime_type,
        file_size, folder_id, folder_path, provider_checksum, provider_checksum_type,
        modified_at, is_folder, is_deleted, indexed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
      ON CONFLICT(account_id, provider_file_id) DO UPDATE SET
        name=excluded.name, mime_type=excluded.mime_type, file_size=excluded.file_size,
        folder_id=excluded.folder_id, folder_path=excluded.folder_path,
        provider_checksum=excluded.provider_checksum,
        provider_checksum_type=excluded.provider_checksum_type,
        modified_at=excluded.modified_at, is_folder=excluded.is_folder,
        is_deleted=0, indexed_at=excluded.indexed_at
    `).bind(
      randomToken(16), account.user_id, account.id, account.provider, item.id,
      item.name, item.mimeType, item.size, item.folderId, item.folderPath,
      item.checksum, item.checksumType, item.modifiedAt, item.isFolder ? 1 : 0, Date.now(),
    ))
  }
  for (let offset = 0; offset < statements.length; offset += 100) {
    const group = statements.slice(offset, offset + 100)
    if (typeof env.DB.batch === 'function') await env.DB.batch(group)
    else for (const statement of group) await statement.run()
  }
  await env.DB.prepare(`
    UPDATE accounts SET files_sync_cursor=?, files_sync_status=?, files_sync_error=NULL,
      files_synced_at=? WHERE user_id=? AND id=?
  `).bind(
    page.cursor,
    page.inProgress ? 'indexing' : 'complete',
    Date.now(),
    account.user_id,
    account.id,
  ).run()
  return { indexed: statements.length, inProgress: page.inProgress }
}

async function syncProviderFiles(account, token, env) {
  try {
    const page = await fetchProviderFilePage(account, token)
    return await saveProviderFilePage(account, page, env)
  } catch (error) {
    const needsPermission = error instanceof ProviderError && error.status === 403 && account.provider === 'google'
    const message = needsPermission
      ? 'Reconnect Google Drive and approve read access to existing files.'
      : 'Could not sync file metadata from this provider. Reconnect the account if access has expired.'
    await env.DB.prepare(`
      UPDATE accounts SET files_sync_status=?, files_sync_error=?
      WHERE user_id=? AND id=?
    `).bind(needsPermission ? 'permission_required' : 'error', message, account.user_id, account.id).run()
    throw error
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
      try {
        await syncProviderFiles(account, token, env)
      } catch (error) {
        console.error('Provider file index sync failed', error instanceof ProviderError ? error.status : 'unknown')
      }
      await env.DB.prepare(`
        UPDATE accounts SET email=?, display_name=?, storage_total=?, storage_used=?,
          storage_available=?, last_synced_at=?, status='connected'
        WHERE user_id=? AND id=?
      `).bind(
        profile.email, profile.displayName, profile.storageTotal, profile.storageUsed,
        profile.storageAvailable, Date.now(), auth.user.id, account.id,
      ).run()
      const fileSyncState = await env.DB.prepare(`
        SELECT files_sync_status, files_synced_at, files_sync_error
        FROM accounts WHERE user_id=? AND id=?
      `).bind(auth.user.id, account.id).first()
      return publicAccount({
        ...account,
        email: profile.email,
        display_name: profile.displayName,
        storage_total: profile.storageTotal,
        storage_used: profile.storageUsed,
        storage_available: profile.storageAvailable,
        last_synced_at: Date.now(),
        status: 'connected',
        files_sync_status: fileSyncState?.files_sync_status ?? 'error',
        files_synced_at: fileSyncState?.files_synced_at ?? null,
        files_sync_error: fileSyncState?.files_sync_error ?? 'Could not sync file metadata from this provider.',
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
    const account = await env.DB.prepare('SELECT status, provider FROM accounts WHERE user_id=? AND id=?')
      .bind(auth.user.id, accountId).first()
    if (!account) return jsonResponse(400, { error: 'Storage account is not connected to this user' })
    if (account.status !== 'connected') return jsonResponse(409, { error: 'Reconnect this storage account before selecting it' })
    if (!providerEnabled(account.provider)) return jsonResponse(409, { error: `${providerName(account.provider)} is temporarily disabled` })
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
