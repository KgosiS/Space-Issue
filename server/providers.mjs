import { open } from 'node:fs/promises'

const providerConfig = {
  google: {
    name: 'Google Drive',
    clientId: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    redirectUri: process.env.GOOGLE_REDIRECT_URI,
    authorizationUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    scopes: ['https://www.googleapis.com/auth/drive.file', 'https://www.googleapis.com/auth/drive.metadata.readonly', 'https://www.googleapis.com/auth/userinfo.email'],
    maxFileSize: 5 * 1024 ** 4,
  },
  onedrive: {
    name: 'OneDrive',
    clientId: process.env.MICROSOFT_CLIENT_ID,
    clientSecret: process.env.MICROSOFT_CLIENT_SECRET,
    redirectUri: process.env.MICROSOFT_REDIRECT_URI,
    authorizationUrl: 'https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize',
    tokenUrl: 'https://login.microsoftonline.com/consumers/oauth2/v2.0/token',
    scopes: ['offline_access', 'User.Read', 'Files.ReadWrite'],
    maxFileSize: 250 * 1024 ** 3,
  },
  dropbox: {
    name: 'Dropbox',
    clientId: process.env.DROPBOX_CLIENT_ID,
    clientSecret: process.env.DROPBOX_CLIENT_SECRET,
    redirectUri: process.env.DROPBOX_REDIRECT_URI,
    authorizationUrl: 'https://www.dropbox.com/oauth2/authorize',
    tokenUrl: 'https://api.dropboxapi.com/oauth2/token',
    scopes: ['account_info.read', 'files.content.read', 'files.content.write', 'files.metadata.read', 'files.metadata.write', 'files.permanent_delete'],
    maxFileSize: 350 * 1024 ** 3,
  },
}

export const providers = providerConfig

export function providerReady(provider) {
  const config = providerConfig[provider]
  return Boolean(config?.clientId && config.clientSecret && config.redirectUri)
}

export function providerSummary() {
  return Object.entries(providerConfig).map(([id, config]) => ({
    id,
    name: config.name,
    configured: providerReady(id),
  }))
}

export function makeAuthorizationUrl(provider, state) {
  const config = providerConfig[provider]
  if (!providerReady(provider)) throw new Error(`${config?.name ?? provider} OAuth is not configured on the server`)
  const url = new URL(config.authorizationUrl)
  url.searchParams.set('client_id', config.clientId)
  url.searchParams.set('redirect_uri', config.redirectUri)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('state', state)
  url.searchParams.set('scope', config.scopes.join(provider === 'google' ? ' ' : ' '))
  if (provider === 'google') {
    url.searchParams.set('access_type', 'offline')
    url.searchParams.set('prompt', 'consent')
  } else if (provider === 'dropbox') {
    url.searchParams.set('token_access_type', 'offline')
  }
  return url.toString()
}

export async function exchangeAuthorizationCode(provider, code) {
  const config = providerConfig[provider]
  if (!providerReady(provider)) throw new Error(`${config?.name ?? provider} OAuth is not configured on the server`)
  const body = new URLSearchParams({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    redirect_uri: config.redirectUri,
    code,
    grant_type: 'authorization_code',
  })
  const response = await fetch(config.tokenUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body,
  })
  const result = await response.json()
  if (!response.ok) throw new Error(`OAuth token exchange failed (${response.status}): ${result.error_description ?? result.error ?? 'provider error'}`)
  return { ...result, expires_at: Date.now() + (result.expires_in ?? 3600) * 1000 }
}

export async function refreshProviderToken(provider, account, decrypt, encrypt, saveTokens) {
  const config = providerConfig[provider]
  let token = decrypt(account.token_data)
  if (token.expires_at > Date.now() + 60_000) return token
  if (!token.refresh_token) throw new Error(`${config.name} authorization expired. Reconnect this account.`)
  const body = new URLSearchParams({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    refresh_token: token.refresh_token,
    grant_type: 'refresh_token',
  })
  const response = await fetch(config.tokenUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body,
  })
  const result = await response.json()
  if (!response.ok) throw new Error(`Could not refresh ${config.name} authorization (${response.status})`)
  token = {
    ...token,
    ...result,
    refresh_token: result.refresh_token ?? token.refresh_token,
    expires_at: Date.now() + (result.expires_in ?? 3600) * 1000,
  }
  saveTokens(account.id, encrypt(token))
  account.token_data = encrypt(token)
  return token
}

async function providerFetch(url, token, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { authorization: `Bearer ${token.access_token}`, ...options.headers },
  })
  if (!response.ok) {
    const body = await response.text()
    throw new Error(`Storage provider request failed (${response.status}): ${body.slice(0, 500)}`)
  }
  return response
}

export async function getProviderAccount(provider, token) {
  if (provider === 'google') {
    const response = await providerFetch('https://www.googleapis.com/drive/v3/about?fields=user(displayName,emailAddress),storageQuota(limit,usage)', token)
    const data = await response.json()
    const total = Number(data.storageQuota?.limit)
    const used = Number(data.storageQuota?.usage ?? 0)
    return { email: data.user.emailAddress, displayName: data.user.displayName, storageTotal: total || null, storageUsed: used, storageAvailable: total ? Math.max(0, total - used) : null }
  }
  if (provider === 'onedrive') {
    const [userResponse, driveResponse] = await Promise.all([
      providerFetch('https://graph.microsoft.com/v1.0/me?$select=displayName,mail,userPrincipalName', token),
      providerFetch('https://graph.microsoft.com/v1.0/me/drive?$select=quota', token),
    ])
    const [user, drive] = await Promise.all([userResponse.json(), driveResponse.json()])
    const total = Number(drive.quota?.total)
    const used = Number(drive.quota?.used ?? 0)
    return { email: user.mail ?? user.userPrincipalName, displayName: user.displayName, storageTotal: total || null, storageUsed: used, storageAvailable: total ? Math.max(0, total - used) : null }
  }
  const [accountResponse, usageResponse] = await Promise.all([
    fetch('https://api.dropboxapi.com/2/users/get_current_account', {
      method: 'POST',
      headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json' },
      body: 'null',
    }),
    fetch('https://api.dropboxapi.com/2/users/get_space_usage', {
      method: 'POST',
      headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json' },
      body: 'null',
    }),
  ])
  if (!accountResponse.ok || !usageResponse.ok) throw new Error('Dropbox account or quota request failed')
  const [account, usage] = await Promise.all([accountResponse.json(), usageResponse.json()])
  const allocation = usage.allocation
  const total = allocation['.tag'] === 'individual' ? Number(allocation.allocated) : null
  const used = Number(usage.used ?? 0)
  return {
    email: account.email,
    displayName: account.name?.display_name,
    storageTotal: total,
    storageUsed: used,
    storageAvailable: total ? Math.max(0, total - used) : null,
  }
}

async function readChunk(handle, position, length) {
  const buffer = Buffer.alloc(length)
  const { bytesRead } = await handle.read(buffer, 0, length, position)
  return buffer.subarray(0, bytesRead)
}

export async function uploadProviderFile(provider, token, filePath, job, reportProgress, reportLocation) {
  if (provider === 'google') return uploadGoogle(token, filePath, job, reportProgress, reportLocation)
  if (provider === 'onedrive') return uploadOneDrive(token, filePath, job, reportProgress, reportLocation)
  return uploadDropbox(token, filePath, job, reportProgress, reportLocation)
}

async function uploadGoogle(token, filePath, job, reportProgress, reportLocation) {
  const response = await providerFetch(
    `https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id,name,size,mimeType,createdTime`,
    token,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json; charset=UTF-8', 'x-upload-content-type': job.mime_type, 'x-upload-content-length': String(job.file_size) },
      body: JSON.stringify({ name: job.filename, mimeType: job.mime_type }),
    },
  )
  const uploadUrl = response.headers.get('location')
  if (!uploadUrl) throw new Error('Google Drive did not return a resumable upload URL')
  const handle = await open(filePath, 'r')
  try {
    const chunkSize = 8 * 1024 * 1024
    for (let offset = 0; offset < job.file_size; offset += chunkSize) {
      const end = Math.min(offset + chunkSize, job.file_size)
      const chunk = await readChunk(handle, offset, end - offset)
      const put = await fetch(uploadUrl, {
        method: 'PUT',
        headers: { 'content-length': String(chunk.length), 'content-range': `bytes ${offset}-${end - 1}/${job.file_size}` },
        body: chunk,
      })
      if (put.status === 308) {
        reportProgress(end)
        continue
      }
      if (!put.ok) throw new Error(`Google Drive upload failed (${put.status})`)
      const uploaded = await put.json()
      reportProgress(end)
      reportLocation(uploaded.id)
      const verified = await verifyGoogle(token, uploaded.id)
      return { providerFileId: verified.id, filename: verified.name, fileSize: Number(verified.size), mimeType: verified.mimeType, folder: '/' }
    }
    throw new Error('Google Drive upload ended without provider confirmation')
  } finally {
    await handle.close()
  }
}

async function verifyGoogle(token, fileId) {
  const response = await providerFetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}?fields=id,name,size,mimeType,trashed`, token)
  const file = await response.json()
  if (file.trashed || !file.id || file.size === undefined) throw new Error('Google Drive file verification failed')
  return file
}

async function uploadOneDrive(token, filePath, job, reportProgress, reportLocation) {
  const safeName = encodeURIComponent(job.filename).replaceAll('%2F', '%252F')
  const create = await providerFetch(`https://graph.microsoft.com/v1.0/me/drive/root:/${safeName}:/createUploadSession`, token, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ item: { '@microsoft.graph.conflictBehavior': 'rename', name: job.filename } }),
  })
  const { uploadUrl } = await create.json()
  if (!uploadUrl) throw new Error('OneDrive did not return an upload session')
  const handle = await open(filePath, 'r')
  try {
    const chunkSize = 10 * 1024 * 1024
    for (let offset = 0; offset < job.file_size; offset += chunkSize) {
      const end = Math.min(offset + chunkSize, job.file_size)
      const chunk = await readChunk(handle, offset, end - offset)
      const put = await fetch(uploadUrl, {
        method: 'PUT',
        headers: { 'content-length': String(chunk.length), 'content-range': `bytes ${offset}-${end - 1}/${job.file_size}` },
        body: chunk,
      })
      if (![200, 201, 202].includes(put.status)) throw new Error(`OneDrive upload failed (${put.status})`)
      const result = await put.json()
      reportProgress(end)
      if (put.status === 200 || put.status === 201) {
        reportLocation(result.id)
        const verified = await verifyOneDrive(token, result.id)
        return { providerFileId: verified.id, filename: verified.name, fileSize: Number(verified.size), mimeType: verified.file?.mimeType ?? job.mime_type, folder: verified.parentReference?.path ?? '/' }
      }
    }
    throw new Error('OneDrive upload ended without provider confirmation')
  } finally {
    await handle.close()
  }
}

async function verifyOneDrive(token, fileId) {
  const response = await providerFetch(`https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(fileId)}?$select=id,name,size,file,parentReference`, token)
  const file = await response.json()
  if (!file.id || file.size === undefined || !file.file) throw new Error('OneDrive file verification failed')
  return file
}

async function uploadDropbox(token, filePath, job, reportProgress, reportLocation) {
  const handle = await open(filePath, 'r')
  try {
    const chunkSize = 8 * 1024 * 1024
    let offset = 0
    const first = await readChunk(handle, offset, Math.min(chunkSize, job.file_size))
    const startResponse = await fetch('https://content.dropboxapi.com/2/files/upload_session/start', {
      method: 'POST',
      headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/octet-stream', 'dropbox-api-arg': JSON.stringify({ close: false }) },
      body: first,
    })
    if (!startResponse.ok) throw new Error(`Dropbox upload session failed (${startResponse.status})`)
    const { session_id: sessionId } = await startResponse.json()
    offset += first.length
    reportProgress(offset)
    if (offset === job.file_size) {
      const finish = await fetch('https://content.dropboxapi.com/2/files/upload_session/finish', {
        method: 'POST',
        headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/octet-stream', 'dropbox-api-arg': JSON.stringify({ cursor: { session_id: sessionId, offset }, commit: { path: `/${job.filename}`, mode: 'add', autorename: true, mute: true, strict_conflict: false } }) },
        body: Buffer.alloc(0),
      })
      if (!finish.ok) throw new Error(`Dropbox upload could not be finalized (${finish.status})`)
      const uploaded = await finish.json()
      reportLocation(uploaded.id)
      const verified = await verifyDropbox(token, uploaded.path_lower)
      return { providerFileId: verified.id, filename: verified.name, fileSize: verified.size, mimeType: job.mime_type, folder: verified.path_display?.replace(/\/[^/]+$/, '') || '/' }
    }
    while (offset < job.file_size) {
      const end = Math.min(offset + chunkSize, job.file_size)
      const chunk = await readChunk(handle, offset, end - offset)
      const isLast = end === job.file_size
      const url = isLast
        ? 'https://content.dropboxapi.com/2/files/upload_session/finish'
        : 'https://content.dropboxapi.com/2/files/upload_session/append_v2'
      const arg = isLast
        ? { cursor: { session_id: sessionId, offset }, commit: { path: `/${job.filename}`, mode: 'add', autorename: true, mute: true, strict_conflict: false } }
        : { cursor: { session_id: sessionId, offset }, close: false }
      const put = await fetch(url, {
        method: 'POST',
        headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/octet-stream', 'dropbox-api-arg': JSON.stringify(arg) },
        body: chunk,
      })
      if (!put.ok) throw new Error(`Dropbox upload failed (${put.status})`)
      offset = end
      reportProgress(offset)
      if (isLast) {
        const file = await put.json()
        reportLocation(file.id)
        const verified = await verifyDropbox(token, file.path_lower)
        return { providerFileId: verified.id, filename: verified.name, fileSize: verified.size, mimeType: job.mime_type, folder: verified.path_display?.replace(/\/[^/]+$/, '') || '/' }
      }
    }
    throw new Error('Dropbox upload ended without provider confirmation')
  } finally {
    await handle.close()
  }
}

export async function verifyProviderFile(provider, token, fileId) {
  const file = provider === 'google'
    ? await verifyGoogle(token, fileId)
    : provider === 'onedrive'
      ? await verifyOneDrive(token, fileId)
      : await verifyDropbox(token, fileId)
  return {
    providerFileId: file.id,
    filename: file.name,
    fileSize: Number(file.size),
    folder: provider === 'onedrive'
      ? file.parentReference?.path ?? '/'
      : provider === 'dropbox'
        ? file.path_display?.replace(/\/[^/]+$/, '') || '/'
        : '/',
  }
}

async function verifyDropbox(token, path) {
  const response = await fetch('https://api.dropboxapi.com/2/files/get_metadata', {
    method: 'POST',
    headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ path, include_media_info: true }),
  })
  if (!response.ok) throw new Error(`Dropbox verification failed (${response.status})`)
  const file = await response.json()
  if (!file.id || file.size === undefined || file['.tag'] !== 'file') throw new Error('Dropbox file verification failed')
  return file
}

export async function downloadProviderFile(provider, token, providerFileId) {
  if (provider === 'google') {
    return providerFetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(providerFileId)}?alt=media`, token)
  }
  if (provider === 'onedrive') {
    return providerFetch(`https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(providerFileId)}/content`, token)
  }
  const response = await fetch('https://content.dropboxapi.com/2/files/download', {
    headers: { authorization: `Bearer ${token.access_token}`, 'dropbox-api-arg': JSON.stringify({ path: providerFileId }) },
  })
  if (!response.ok) throw new Error(`Dropbox download failed (${response.status})`)
  return response
}

export function createFileStream(path) {
  return createReadStream(path)
}
