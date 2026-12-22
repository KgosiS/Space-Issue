import { authenticate, jsonResponse, rateLimit, requireCsrf } from './auth.js'
import { randomToken } from './auth-crypto.js'
import { decryptProviderToken, encryptProviderToken } from './provider-crypto.js'
import { getProviderConfig, providerEnabled, providerName } from './provider-config.js'
import {
  markAccountStatus,
  ProviderError,
  providerJson,
  refreshAccessToken,
} from './providers.js'

const fragmentSize = 10 * 1024 * 1024
const dropboxChunkSize = 8 * 1024 * 1024
const dropboxChunkTimeoutMs = 60_000
const checksumQueryChunkSize = 48
const accountQueryChunkSize = 90
const allowedExtensions = new Set(['heic', 'heif', 'jpg', 'jpeg', 'png', 'mov', 'mp4'])
const dropboxSessionUrls = {
  start: 'https://content.dropboxapi.com/2/files/upload_session/start',
  append: 'https://content.dropboxapi.com/2/files/upload_session/append_v2',
  finish: 'https://content.dropboxapi.com/2/files/upload_session/finish',
}

async function parseJson(request) {
  const declaredLength = Number(request.headers.get('content-length') ?? 0)
  if (declaredLength > 256 * 1024) return null
  const text = await request.text()
  if (text.length > 256 * 1024) return null
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

function validFilename(filename) {
  return typeof filename === 'string' &&
    filename.length > 0 &&
    filename.length <= 255 &&
    filename !== '.' &&
    filename !== '..' &&
    !filename.includes('/') &&
    !filename.includes('\\') &&
    ![...filename].some(character => {
      const code = character.charCodeAt(0)
      return code < 32 || code === 127
    }) &&
    allowedExtensions.has(filename.split('.').pop()?.toLowerCase() ?? '')
}

function hasControlCharacters(value) {
  return [...value].some(character => {
    const code = character.charCodeAt(0)
    return code < 32 || code === 127
  })
}

function validMimeType(mimeType, filename) {
  if (typeof mimeType !== 'string' || mimeType.length < 1 || mimeType.length > 255) return false
  if (mimeType === 'application/octet-stream') return true
  const extension = filename.split('.').pop()?.toLowerCase()
  return ['heic', 'heif', 'jpg', 'jpeg', 'png'].includes(extension)
    ? mimeType.startsWith('image/')
    : mimeType.startsWith('video/')
}

function validUploadFile(file) {
  return file && validFilename(file.name) &&
    Number.isSafeInteger(file.size) && file.size > 0 &&
    validMimeType(file.mimeType, file.name) &&
    typeof file.checksum === 'string' && /^[a-f0-9]{64}$/i.test(file.checksum) &&
    (file.accountId === undefined || file.accountId === null ||
      typeof file.accountId === 'string' && file.accountId.length > 0 && file.accountId.length <= 128)
}

function safeHttpsUrl(value) {
  if (typeof value !== 'string') return ''
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && !url.username && !url.password && !url.hash ? url.toString() : ''
  } catch {
    return ''
  }
}

async function authenticateWrite(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return { response: auth.response }
  if (!await requireCsrf(request, auth.session)) {
    return { response: jsonResponse(403, { error: 'CSRF validation failed' }) }
  }
  return auth
}

function chunks(items, size) {
  const result = []
  for (let offset = 0; offset < items.length; offset += size) {
    result.push(items.slice(offset, offset + size))
  }
  return result
}

async function findDuplicateChecksums(userId, checksums, env) {
  const duplicates = new Set()
  const uniqueChecksums = [...new Set(checksums)]
  for (const group of chunks(uniqueChecksums, checksumQueryChunkSize)) {
    const placeholders = group.map(() => '?').join(',')
    const rows = await env.DB.prepare(`
      SELECT checksum FROM media WHERE user_id=? AND checksum IN (${placeholders})
      UNION
      SELECT checksum FROM upload_jobs
      WHERE user_id=? AND checksum IN (${placeholders}) AND (
        status IN ('Preparing', 'Uploading', 'Verifying') OR
        (status='Failed' AND (session_data IS NOT NULL OR provider_file_id IS NOT NULL))
      )
    `).bind(userId, ...group, userId, ...group).all()
    for (const row of rows.results ?? []) duplicates.add(row.checksum)
  }
  return duplicates
}

async function loadOwnedAccounts(userId, accountIds, env) {
  const accounts = new Map()
  const uniqueIds = [...new Set(accountIds.filter(id => typeof id === 'string' && id))]
  for (const group of chunks(uniqueIds, accountQueryChunkSize)) {
    const placeholders = group.map(() => '?').join(',')
    const rows = await env.DB.prepare(`
      SELECT id, user_id, provider, email, status, storage_available, last_synced_at FROM accounts
      WHERE user_id=? AND id IN (${placeholders})
    `).bind(userId, ...group).all()
    for (const account of rows.results ?? []) accounts.set(account.id, account)
  }
  return accounts
}

async function loadReservedUploadBytes(userId, env) {
  const rows = await env.DB.prepare(`
    SELECT upload_jobs.account_id, SUM(upload_jobs.file_size) AS reserved_bytes
    FROM upload_jobs
    JOIN accounts ON accounts.id=upload_jobs.account_id AND accounts.user_id=upload_jobs.user_id
    WHERE upload_jobs.user_id=? AND (
      upload_jobs.status IN ('Preparing', 'Uploading', 'Verifying', 'Retrying', 'Paused') OR
      (upload_jobs.status='Completed' AND upload_jobs.completed_at > accounts.last_synced_at)
    )
    GROUP BY upload_jobs.account_id
  `).bind(userId).all()
  return new Map((rows.results ?? []).map(row => [row.account_id, Number(row.reserved_bytes)]))
}

function accountAvailableBytes(account, reservedBytes) {
  if (!account?.last_synced_at) return null
  if (account.provider === 'google' && account.storage_available === null) return Infinity
  if (!Number.isSafeInteger(account.storage_available) || account.storage_available < 0) return null
  return Math.max(0, account.storage_available - (reservedBytes.get(account.id) ?? 0))
}

async function planUploads(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  const body = await parseJson(request)
  if (!Array.isArray(body?.files) || body.files.length < 1 || body.files.length > 200 ||
    !body.files.every(validUploadFile)) {
    return jsonResponse(400, { error: 'Select 1 to 200 supported photo or video files with valid metadata and SHA-256 checksums' })
  }

  const defaultAccount = body.files.some(file => !file.accountId)
    ? await env.DB.prepare(`
      SELECT accounts.id
      FROM user_preferences preferences
      JOIN accounts ON accounts.id=preferences.default_account_id
        AND accounts.user_id=preferences.user_id AND accounts.status='connected'
      WHERE preferences.user_id=?
    `).bind(auth.user.id).first()
    : null
  const accounts = await loadOwnedAccounts(auth.user.id, [
    ...body.files.map(file => file.accountId ?? defaultAccount?.id),
  ], env)
  const duplicateChecksums = await findDuplicateChecksums(
    auth.user.id,
    body.files.map(file => file.checksum.toLowerCase()),
    env,
  )
  const reservedBytes = await loadReservedUploadBytes(auth.user.id, env)
  const plannedBytes = new Map()
  const seen = new Set()
  const jobs = []
  for (const file of body.files) {
    const checksum = file.checksum.toLowerCase()
    if (seen.has(checksum) || duplicateChecksums.has(checksum)) {
      jobs.push({
        clientId: String(file.clientId ?? ''),
        filename: file.name,
        size: file.size,
        checksum,
        accepted: false,
        error: 'This file is already in the library or an upload is already in progress.',
      })
      seen.add(checksum)
      continue
    }
    seen.add(checksum)

    const account = accounts.get(file.accountId ?? defaultAccount?.id)
    if (!account || account.status !== 'connected') {
      jobs.push({
        clientId: String(file.clientId ?? ''),
        filename: file.name,
        size: file.size,
        checksum,
        accepted: false,
        error: file.accountId ? 'Selected storage account is not connected to this user.' : 'Choose a connected default upload destination first.',
      })
      continue
    }
    const config = getProviderConfig(account.provider, env)
    if (!providerEnabled(account.provider)) {
      jobs.push({
        clientId: String(file.clientId ?? ''),
        filename: file.name,
        size: file.size,
        checksum,
        accepted: false,
        error: `${providerName(account.provider)} uploads are temporarily disabled.`,
      })
      continue
    }
    if (!config?.clientId || !config.clientSecret || !config.redirectUri) {
      jobs.push({
        clientId: String(file.clientId ?? ''),
        filename: file.name,
        size: file.size,
        checksum,
        accepted: false,
        error: `${providerName(account.provider)} is not configured on the API.`,
      })
      continue
    }
    if (file.size > config.maxFileBytes) {
      jobs.push({
        clientId: String(file.clientId ?? ''),
        filename: file.name,
        size: file.size,
        checksum,
        accepted: false,
        error: 'File exceeds the provider upload limit.',
      })
      continue
    }
    const availableBytes = accountAvailableBytes(account, reservedBytes)
    if (availableBytes === null) {
      jobs.push({
        clientId: String(file.clientId ?? ''),
        filename: file.name,
        size: file.size,
        checksum,
        accepted: false,
        error: 'Storage quota is unavailable. Sync this storage account before uploading.',
      })
      continue
    }
    const alreadyPlanned = plannedBytes.get(account.id) ?? 0
    if (file.size > availableBytes - alreadyPlanned) {
      jobs.push({
        clientId: String(file.clientId ?? ''),
        filename: file.name,
        size: file.size,
        checksum,
        accepted: false,
        error: `Not enough verified storage space on ${providerName(account.provider)}.`,
      })
      continue
    }
    plannedBytes.set(account.id, alreadyPlanned + file.size)
    jobs.push({
      clientId: String(file.clientId ?? ''),
      filename: file.name,
      size: file.size,
      checksum,
      accepted: true,
      account: {
        id: account.id,
        provider: account.provider,
        providerName: providerName(account.provider),
        email: account.email,
      },
    })
  }
  return jsonResponse(200, { jobs })
}

async function createBatch(request, env) {
  const auth = await authenticateWrite(request, env)
  if (auth.response) return auth.response
  const body = await parseJson(request)
  if (!Array.isArray(body?.files) || body.files.length < 1 || body.files.length > 200 ||
    !body.files.every(file => validUploadFile({ ...file, mimeType: file?.mimeType }) &&
      typeof file.accountId === 'string')) {
    return jsonResponse(400, { error: 'Select 1 to 200 supported files and a connected destination for each' })
  }
  const files = []
  const duplicateChecksums = await findDuplicateChecksums(
    auth.user.id,
    body.files.map(file => file.checksum.toLowerCase()),
    env,
  )
  const seen = new Set()
  for (const file of body.files) {
    const checksum = file.checksum.toLowerCase()
    if (seen.has(checksum) || duplicateChecksums.has(checksum)) {
      return jsonResponse(409, { error: `${file.name} is already in the library or an upload is in progress` })
    }
    seen.add(checksum)
  }
  const accounts = await loadOwnedAccounts(auth.user.id, body.files.map(file => file.accountId), env)
  const reservedBytes = await loadReservedUploadBytes(auth.user.id, env)
  const requestedBytes = new Map()
  for (const file of body.files) {
    const account = accounts.get(file.accountId)
    if (!account || account.status !== 'connected') {
      return jsonResponse(409, { error: `Selected destination for ${file.name} is not connected to this user` })
    }
    if (!providerEnabled(account.provider)) {
      return jsonResponse(503, { error: `${providerName(account.provider)} uploads are temporarily disabled` })
    }
    const config = getProviderConfig(account.provider, env)
    if (!config?.clientId || !config.clientSecret || !config.redirectUri) {
      return jsonResponse(503, { error: `${providerName(account.provider)} is not configured on the API` })
    }
    if (file.size > config.maxFileBytes) return jsonResponse(413, { error: `${file.name} exceeds the provider upload limit` })
    requestedBytes.set(account.id, (requestedBytes.get(account.id) ?? 0) + file.size)
    files.push({
      ...file,
      checksum: file.checksum.toLowerCase(),
      groupName: typeof file.groupName === 'string' ? file.groupName.slice(0, 100) : '',
      account,
    })
  }
  for (const [accountId, size] of requestedBytes) {
    const account = accounts.get(accountId)
    const availableBytes = accountAvailableBytes(account, reservedBytes)
    if (availableBytes === null) {
      return jsonResponse(409, { error: 'Storage quota is unavailable. Sync the selected storage account before uploading.' })
    }
    if (size > availableBytes) {
      return jsonResponse(409, { error: `Not enough verified storage space on ${providerName(account.provider)}.` })
    }
  }

  const batchId = randomToken(16)
  const now = Date.now()
  const jobs = files.map(file => ({
    id: randomToken(16),
    batchId,
    filename: file.name,
    mimeType: file.mimeType,
    size: file.size,
    checksum: file.checksum,
    groupName: file.groupName,
    accountId: file.account.id,
    account: {
      id: file.account.id,
      provider: file.account.provider,
      providerName: providerName(file.account.provider),
      email: file.account.email,
    },
    status: 'Preparing',
  }))
  const statements = [
    env.DB.prepare('INSERT INTO upload_batches(id, user_id, created_at, status) VALUES (?, ?, ?, ?)')
      .bind(batchId, auth.user.id, now, 'Uploading'),
    ...jobs.map(job => env.DB.prepare(`
      INSERT INTO upload_jobs(
        id, user_id, batch_id, filename, mime_type, file_size, checksum, account_id,
        group_name, status, bytes_transferred, started_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Preparing', 0, ?)
    `).bind(
      job.id, auth.user.id, batchId, job.filename, job.mimeType, job.size,
      job.checksum, job.accountId, job.groupName, now,
    )),
  ]
  try {
    await env.DB.batch(statements)
  } catch {
    return jsonResponse(409, { error: 'Upload batch could not be created. Check for duplicate files and try again.' })
  }
  return jsonResponse(201, { batchId, jobs })
}

async function loadOwnedJob(userId, jobId, env) {
  return env.DB.prepare(`
    SELECT jobs.*, accounts.provider, accounts.email AS account_email,
      accounts.status AS account_status, accounts.token_data, accounts.provider_user_id
    FROM upload_jobs jobs
    JOIN accounts ON accounts.id=jobs.account_id AND accounts.user_id=jobs.user_id
    WHERE jobs.user_id=? AND jobs.id=?
  `).bind(userId, jobId).first()
}

function providerAccountForJob(job) {
  return {
    id: job.account_id,
    user_id: job.user_id,
    provider: job.provider,
    token_data: job.token_data,
    status: job.account_status,
  }
}

async function encryptSession(session, env) {
  return encryptProviderToken(session, env.TOKEN_ENCRYPTION_KEY)
}

async function decryptSession(job, env) {
  if (!job.session_data) return null
  return decryptProviderToken(job.session_data, env.TOKEN_ENCRYPTION_KEY)
}

async function createGoogleSession(job, token) {
  const endpoint = new URL('https://www.googleapis.com/upload/drive/v3/files')
  endpoint.searchParams.set('uploadType', 'resumable')
  endpoint.searchParams.set('fields', 'id,name,size,mimeType,createdTime')
  const { response } = await providerJson(endpoint, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token.access_token}`,
      'content-type': 'application/json; charset=UTF-8',
      'x-upload-content-type': job.mime_type,
      'x-upload-content-length': String(job.file_size),
    },
    body: JSON.stringify({ name: job.filename, mimeType: job.mime_type }),
  })
  const sessionUrl = safeHttpsUrl(response.headers.get('location'))
  if (!sessionUrl || new URL(sessionUrl).hostname !== 'www.googleapis.com') throw new ProviderError(502)
  return { provider: 'google', sessionUrl, expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000 }
}

async function createOneDriveSession(job, token) {
  const name = encodeURIComponent(job.filename)
  const endpoint = `https://graph.microsoft.com/v1.0/me/drive/root:/${name}:/createUploadSession`
  const { body } = await providerJson(endpoint, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token.access_token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      item: { '@microsoft.graph.conflictBehavior': 'rename', name: job.filename },
    }),
  })
  const uploadUrl = safeHttpsUrl(body.uploadUrl)
  if (!uploadUrl) throw new ProviderError(502)
  const parsedExpiry = Date.parse(body.expirationDateTime ?? '')
  return {
    provider: 'onedrive',
    uploadUrl,
    expiresAt: Number.isFinite(parsedExpiry) ? parsedExpiry : Date.now() + 60 * 60 * 1000,
    fragmentSize,
    fragmentSizeMultiple: 320 * 1024,
  }
}

async function createDropboxSession(token) {
  const { body } = await providerJson(dropboxSessionUrls.start, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token.access_token}`,
      'content-type': 'application/octet-stream',
      'dropbox-api-arg': JSON.stringify({ close: false }),
    },
    body: new Uint8Array(),
  }, dropboxChunkTimeoutMs)
  if (typeof body.session_id !== 'string' || !body.session_id ||
    body.session_id.length > 1024 || hasControlCharacters(body.session_id)) {
    throw new ProviderError(502)
  }
  return {
    provider: 'dropbox',
    sessionId: body.session_id,
    expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000,
  }
}

async function getUploadSession(request, env, jobId) {
  const auth = await authenticateWrite(request, env)
  if (auth.response) return auth.response
  const job = await loadOwnedJob(auth.user.id, jobId, env)
  if (!job) return jsonResponse(404, { error: 'Upload job not found' })
  if (job.status === 'Completed' || job.status === 'Cancelled') {
    return jsonResponse(409, { error: 'This upload is no longer active' })
  }
  if (job.account_status !== 'connected') {
    return jsonResponse(409, { error: 'Reconnect the selected storage account before resuming this upload' })
  }
  if (!providerEnabled(job.provider)) {
    return jsonResponse(503, { error: `${providerName(job.provider)} uploads are temporarily disabled` })
  }

  try {
    const account = providerAccountForJob(job)
    const token = await refreshAccessToken(account, env)
    let session = await decryptSession(job, env)
    const now = Date.now()
    if (session?.expiresAt && session.expiresAt <= now) {
      session = null
      await env.DB.prepare(`
        UPDATE upload_jobs SET session_data=NULL, session_expires_at=NULL, bytes_transferred=0
        WHERE user_id=? AND id=?
      `).bind(auth.user.id, job.id).run()
      job.bytes_transferred = 0
    }

    if (job.provider === 'google' || job.provider === 'onedrive') {
      if (!session) {
        session = job.provider === 'google'
          ? await createGoogleSession(job, token)
          : await createOneDriveSession(job, token)
        const ciphertext = await encryptSession(session, env)
        await env.DB.prepare(`
          UPDATE upload_jobs SET session_data=?, session_expires_at=?, status='Uploading',
            bytes_transferred=0, error=NULL WHERE user_id=? AND id=?
        `).bind(ciphertext, session.expiresAt, auth.user.id, job.id).run()
      } else {
        await env.DB.prepare(`
          UPDATE upload_jobs SET status='Uploading', error=NULL WHERE user_id=? AND id=?
        `).bind(auth.user.id, job.id).run()
      }
      return jsonResponse(200, {
        provider: job.provider,
        sessionUrl: session.sessionUrl,
        uploadUrl: session.uploadUrl,
        expiresAt: session.expiresAt,
        fragmentSize: session.fragmentSize,
        fragmentSizeMultiple: session.fragmentSizeMultiple,
        bytesTransferred: job.bytes_transferred,
      })
    }

    if (job.provider === 'dropbox') {
      if (session && session.provider !== 'dropbox') throw new ProviderError(500)
      if (job.provider_file_id) {
        return jsonResponse(200, {
          provider: 'dropbox',
          providerFileId: job.provider_file_id,
          chunkSize: dropboxChunkSize,
          bytesTransferred: job.bytes_transferred,
        })
      }
      if (!session) {
        session = await createDropboxSession(token)
        const ciphertext = await encryptSession(session, env)
        await env.DB.prepare(`
          UPDATE upload_jobs SET session_data=?, session_expires_at=?, status='Uploading',
            bytes_transferred=0, error=NULL WHERE user_id=? AND id=?
        `).bind(ciphertext, session.expiresAt, auth.user.id, job.id).run()
        job.bytes_transferred = 0
      } else {
        await env.DB.prepare(`
          UPDATE upload_jobs SET status='Uploading', error=NULL WHERE user_id=? AND id=?
        `).bind(auth.user.id, job.id).run()
      }
      return jsonResponse(200, {
        provider: 'dropbox',
        expiresAt: session.expiresAt,
        chunkSize: dropboxChunkSize,
        bytesTransferred: job.bytes_transferred,
      })
    }
    return jsonResponse(409, { error: 'Unsupported storage provider for direct upload' })
  } catch (error) {
    if (error instanceof ProviderError &&
      (error.status === 401 || error.status === 403 || error.code === 'invalid_grant')) {
      await markAccountStatus(providerAccountForJob(job), env, 'reconnect_required')
      return jsonResponse(401, { error: 'Storage authorization expired. Reconnect this account.' })
    }
    console.error('Direct upload session could not be prepared')
    return jsonResponse(502, { error: 'Storage provider could not prepare an upload session' })
  }
}

function parseDropboxRange(value, fileSize) {
  const finalize = value?.match(/^bytes \*\/(\d+)$/)
  if (finalize) {
    const total = Number(finalize[1])
    return Number.isSafeInteger(total) && total === fileSize
      ? { start: total, end: total - 1, total, finalize: true }
      : null
  }
  const range = value?.match(/^bytes (\d+)-(\d+)\/(\d+)$/)
  if (!range) return null
  const start = Number(range[1])
  const end = Number(range[2])
  const total = Number(range[3])
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) ||
    !Number.isSafeInteger(total) || total !== fileSize || start < 0 ||
    end < start || end >= total || end - start + 1 > dropboxChunkSize) return null
  return { start, end, total, finalize: false }
}

async function readDropboxChunk(request) {
  const reader = request.body?.getReader()
  if (!reader) return new Uint8Array()
  const chunks = []
  let total = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > dropboxChunkSize) {
      await reader.cancel()
      return null
    }
    chunks.push(value)
  }
  const body = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.byteLength
  }
  return body
}

async function saveDropboxUploadState(job, env, { bytesTransferred, providerFileId = null }) {
  await env.DB.prepare(`
    UPDATE upload_jobs SET
      bytes_transferred=MAX(bytes_transferred, ?),
      provider_file_id=COALESCE(?, provider_file_id),
      status='Uploading', error=NULL
    WHERE user_id=? AND id=? AND status IN ('Preparing', 'Uploading', 'Verifying')
  `).bind(bytesTransferred, providerFileId, job.user_id, job.id).run()
}

async function saveDropboxUploadOffset(job, env, bytesTransferred) {
  await env.DB.prepare(`
    UPDATE upload_jobs SET bytes_transferred=?
    WHERE user_id=? AND id=? AND bytes_transferred=?
      AND status IN ('Preparing', 'Uploading', 'Verifying')
  `).bind(bytesTransferred, job.user_id, job.id, job.bytes_transferred).run()
}

async function uploadDropboxChunk(request, env, jobId) {
  const auth = await authenticateWrite(request, env)
  if (auth.response) return auth.response
  const job = await loadOwnedJob(auth.user.id, jobId, env)
  if (!job) return jsonResponse(404, { error: 'Upload job not found' })
  if (job.provider !== 'dropbox') return jsonResponse(409, { error: 'This upload does not use Dropbox' })
  if (!providerEnabled(job.provider)) {
    return jsonResponse(503, { error: `${providerName(job.provider)} uploads are temporarily disabled` })
  }
  if (job.status === 'Completed' || job.status === 'Cancelled') {
    return jsonResponse(409, { error: 'This upload is no longer active' })
  }
  if (job.account_status !== 'connected') {
    return jsonResponse(409, { error: 'Reconnect the selected storage account before resuming this upload' })
  }
  if (job.provider_file_id) {
    return jsonResponse(200, {
      providerFileId: job.provider_file_id,
      bytesTransferred: job.file_size,
    })
  }

  const range = parseDropboxRange(request.headers.get('content-range'), job.file_size)
  if (!range) return jsonResponse(400, { error: 'Dropbox upload range is invalid' })
  const declaredLength = Number(request.headers.get('content-length') ?? 0)
  if (declaredLength > dropboxChunkSize) {
    return jsonResponse(413, { error: 'Dropbox upload chunks cannot exceed 8 MiB' })
  }
  if (range.start !== job.bytes_transferred) {
    return jsonResponse(409, {
      error: 'Dropbox upload offset changed. Resume from the confirmed position.',
      correctOffset: job.bytes_transferred,
    })
  }

  let chunk
  try {
    chunk = await readDropboxChunk(request)
  } catch {
    return jsonResponse(400, { error: 'Dropbox upload chunk could not be read' })
  }
  if (!chunk) return jsonResponse(413, { error: 'Dropbox upload chunks cannot exceed 8 MiB' })
  const expectedLength = range.finalize ? 0 : range.end - range.start + 1
  if (chunk.byteLength !== expectedLength || chunk.byteLength > dropboxChunkSize) {
    return jsonResponse(400, { error: 'Dropbox upload chunk size does not match its range' })
  }
  if (range.finalize && job.bytes_transferred !== job.file_size) {
    return jsonResponse(409, {
      error: 'Dropbox upload is not ready to finalize.',
      correctOffset: job.bytes_transferred,
    })
  }

  const account = providerAccountForJob(job)
  try {
    const token = await refreshAccessToken(account, env)
    const session = await decryptSession(job, env)
    if (session?.provider !== 'dropbox' || !session.sessionId) {
      return jsonResponse(409, { error: 'Dropbox upload session expired. Request a new session and resume.' })
    }

    const isFinal = range.finalize || range.end + 1 === range.total
    const endpoint = isFinal ? dropboxSessionUrls.finish : dropboxSessionUrls.append
    const argument = isFinal
      ? {
        cursor: { session_id: session.sessionId, offset: range.start },
        commit: {
          path: `/${job.filename}`,
          mode: 'add',
          autorename: false,
          mute: true,
          strict_conflict: false,
        },
      }
      : {
        cursor: { session_id: session.sessionId, offset: range.start },
        close: false,
      }
    const { body } = await providerJson(endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token.access_token}`,
        'content-type': 'application/octet-stream',
        'dropbox-api-arg': JSON.stringify(argument),
      },
      body: chunk,
    }, dropboxChunkTimeoutMs)

    if (isFinal) {
      if (typeof body.id !== 'string' || !body.id || body.id.length > 2048 ||
        hasControlCharacters(body.id) || body.name !== job.filename ||
        Number(body.size) !== job.file_size) {
        throw new ProviderError(502)
      }
      await saveDropboxUploadState(job, env, {
        bytesTransferred: job.file_size,
        providerFileId: body.id,
      })
      return jsonResponse(200, {
        providerFileId: body.id,
        bytesTransferred: job.file_size,
      })
    }

    const bytesTransferred = range.end + 1
    await saveDropboxUploadState(job, env, { bytesTransferred })
    return jsonResponse(200, { bytesTransferred })
  } catch (error) {
    if (error instanceof ProviderError && error.status === 409) {
      const correctOffset = Number(error.details?.error?.incorrect_offset?.correct_offset)
      if (Number.isSafeInteger(correctOffset) && correctOffset >= 0 && correctOffset <= job.file_size) {
        try {
          await saveDropboxUploadOffset(job, env, correctOffset)
        } catch {
          return jsonResponse(503, { error: 'Dropbox upload position could not be saved. Retry the upload.' })
        }
        return jsonResponse(409, {
          error: 'Dropbox upload offset changed. Resume from the confirmed position.',
          correctOffset,
        })
      }
      return jsonResponse(409, { error: 'Dropbox rejected this upload chunk.' })
    }
    if (error instanceof ProviderError &&
      (error.status === 401 || error.status === 403 || error.code === 'invalid_grant')) {
      await markAccountStatus(account, env, 'reconnect_required')
      return jsonResponse(401, { error: 'Storage authorization expired. Reconnect this account.' })
    }
    console.error('Dropbox upload chunk could not be transferred')
    return jsonResponse(502, { error: 'Dropbox could not accept this upload chunk' })
  }
}

async function saveUploadProgress(request, env, jobId) {
  const auth = await authenticateWrite(request, env)
  if (auth.response) return auth.response
  const body = await parseJson(request)
  if (!Number.isSafeInteger(body?.bytesTransferred) || body.bytesTransferred < 0) {
    return jsonResponse(400, { error: 'Upload progress is invalid' })
  }
  const job = await loadOwnedJob(auth.user.id, jobId, env)
  if (!job) return jsonResponse(404, { error: 'Upload job not found' })
  if (job.provider === 'dropbox') {
    return jsonResponse(409, { error: 'Dropbox upload progress is recorded by the API' })
  }
  if (!['Preparing', 'Uploading', 'Verifying'].includes(job.status) ||
    body.bytesTransferred > job.file_size) {
    return jsonResponse(409, { error: 'Upload is no longer active or progress exceeds the file size' })
  }
  try {
    await env.DB.prepare(`
      UPDATE upload_jobs SET status='Uploading',
        bytes_transferred=MAX(bytes_transferred, ?),
        error=NULL
      WHERE user_id=? AND id=? AND status IN ('Preparing', 'Uploading', 'Verifying')
    `).bind(
      body.bytesTransferred,
      auth.user.id,
      job.id,
    ).run()
  } catch {
    return jsonResponse(503, { error: 'Upload progress could not be saved. The provider may have accepted the last chunk.' })
  }
  return jsonResponse(200, { bytesTransferred: Math.max(job.bytes_transferred, body.bytesTransferred) })
}

async function providerFileDetails(job, token, providerFileId) {
  if (job.provider === 'google') {
    const endpoint = `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(providerFileId)}?fields=id,name,size,mimeType,md5Checksum,trashed,webContentLink`
    const { body } = await providerJson(endpoint, {
      headers: { authorization: `Bearer ${token.access_token}` },
    })
    if (!body.id || body.trashed || !Number.isSafeInteger(Number(body.size))) throw new ProviderError(502)
    return {
      id: body.id,
      name: body.name,
      size: Number(body.size),
      mimeType: body.mimeType,
      providerChecksum: body.md5Checksum ?? null,
      providerChecksumType: body.md5Checksum ? 'md5' : null,
      folder: '/',
      webContentLink: body.webContentLink,
    }
  }
  if (job.provider === 'onedrive') {
    const endpoint = `https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(providerFileId)}?$select=id,name,size,file,parentReference`
    const { body } = await providerJson(endpoint, {
      headers: { authorization: `Bearer ${token.access_token}` },
    })
    if (!body.id || !body.file || !Number.isSafeInteger(Number(body.size))) throw new ProviderError(502)
    return {
      id: body.id,
      name: body.name,
      size: Number(body.size),
      mimeType: body.file.mimeType,
      providerChecksum: body.file.hashes?.sha256Hash ?? body.file.hashes?.sha1Hash ?? body.file.hashes?.quickXorHash ?? null,
      providerChecksumType: body.file.hashes?.sha256Hash
        ? 'sha256'
        : body.file.hashes?.sha1Hash ? 'sha1' : body.file.hashes?.quickXorHash ? 'quickXorHash' : null,
      folder: body.parentReference?.path ?? '/',
    }
  }
  const { body } = await providerJson('https://api.dropboxapi.com/2/files/get_metadata', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token.access_token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ path: providerFileId, include_media_info: true }),
  })
  if (!body.id || body['.tag'] !== 'file' || !Number.isSafeInteger(Number(body.size))) {
    throw new ProviderError(502)
  }
  return {
    id: body.id,
    name: body.name,
    size: Number(body.size),
    mimeType: job.mime_type,
    providerChecksum: body.content_hash ?? null,
    providerChecksumType: body.content_hash ? 'dropbox_content_hash' : null,
    folder: body.path_display?.replace(/\/[^/]+$/, '') || '/',
  }
}

async function updateBatchStatus(env, userId, batchId) {
  await env.DB.prepare(`
    UPDATE upload_batches SET status=CASE
      WHEN EXISTS (
        SELECT 1 FROM upload_jobs WHERE user_id=? AND batch_id=?
          AND status NOT IN ('Completed', 'Failed', 'Cancelled')
      ) THEN 'Uploading'
      WHEN EXISTS (
        SELECT 1 FROM upload_jobs WHERE user_id=? AND batch_id=? AND status='Completed'
      ) AND EXISTS (
        SELECT 1 FROM upload_jobs WHERE user_id=? AND batch_id=? AND status IN ('Failed', 'Cancelled')
      ) THEN 'Partial'
      WHEN EXISTS (
        SELECT 1 FROM upload_jobs WHERE user_id=? AND batch_id=? AND status='Failed'
      ) THEN 'Failed'
      WHEN EXISTS (
        SELECT 1 FROM upload_jobs WHERE user_id=? AND batch_id=? AND status='Cancelled'
      ) AND NOT EXISTS (
        SELECT 1 FROM upload_jobs WHERE user_id=? AND batch_id=? AND status='Completed'
      ) THEN 'Cancelled'
      ELSE 'Completed'
    END
    WHERE user_id=? AND id=?
  `).bind(
    userId, batchId, userId, batchId, userId, batchId,
    userId, batchId, userId, batchId, userId, batchId,
  ).run()
}

async function completeUpload(request, env, jobId, useStoredReference = false) {
  const auth = await authenticateWrite(request, env)
  if (auth.response) return auth.response
  const body = await parseJson(request)
  const job = await loadOwnedJob(auth.user.id, jobId, env)
  if (!job) return jsonResponse(404, { error: 'Upload job not found' })
  if (job.status === 'Cancelled') return jsonResponse(409, { error: 'Upload was cancelled' })
  if (job.status === 'Completed') return jsonResponse(409, { error: 'Upload is already complete' })
  const providerFileId = useStoredReference
    ? job.provider_file_id
    : typeof body?.providerFileId === 'string' ? body.providerFileId : job.provider_file_id
  if (!providerFileId || providerFileId.length > 2048 || hasControlCharacters(providerFileId)) {
    return jsonResponse(400, { error: 'Provider file reference is invalid' })
  }
  if (job.account_status !== 'connected') {
    return jsonResponse(409, { error: 'Reconnect the selected storage account before verifying this upload' })
  }
  if (!providerEnabled(job.provider)) {
    return jsonResponse(503, { error: `${providerName(job.provider)} uploads are temporarily disabled` })
  }

  try {
    const token = await refreshAccessToken(providerAccountForJob(job), env)
    const providerFile = await providerFileDetails(job, token, providerFileId)
    const expectedMime = job.mime_type.split('/')[0]
    const verifiedMime = typeof providerFile.mimeType === 'string' ? providerFile.mimeType : ''
    if (providerFile.size !== job.file_size || providerFile.name !== job.filename ||
      (verifiedMime && expectedMime !== 'application' && verifiedMime.split('/')[0] !== expectedMime)) {
      return jsonResponse(409, { error: 'Provider file metadata does not match the selected original' })
    }
    const savedMimeType = verifiedMime || job.mime_type
    const now = Date.now()
    const mediaId = randomToken(16)
    await env.DB.prepare(`
      UPDATE upload_jobs SET provider_file_id=?, status='Verifying',
        bytes_transferred=file_size, error=NULL
      WHERE user_id=? AND id=? AND status IN ('Preparing', 'Uploading', 'Verifying', 'Failed')
    `).bind(providerFile.id, auth.user.id, job.id).run()
    try {
      await env.DB.batch([
        env.DB.prepare(`
          INSERT INTO media(
            id, user_id, job_id, batch_id, original_filename, mime_type, file_size,
            checksum, provider, account_id, provider_file_id, folder, uploaded_at,
            verification_status, provider_checksum, provider_checksum_type
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'verified', ?, ?)
        `).bind(
          mediaId, auth.user.id, job.id, job.batch_id, job.filename, savedMimeType,
          job.file_size, job.checksum, job.provider, job.account_id, providerFile.id,
          providerFile.folder, now, providerFile.providerChecksum, providerFile.providerChecksumType,
        ),
        env.DB.prepare(`
          UPDATE upload_jobs SET status='Completed', bytes_transferred=file_size,
            completed_at=?, error=NULL, session_data=NULL, session_expires_at=NULL
          WHERE user_id=? AND id=? AND status='Verifying'
        `).bind(now, auth.user.id, job.id),
      ])
      await updateBatchStatus(env, auth.user.id, job.batch_id)
    } catch {
      return jsonResponse(503, { error: 'The provider verified the file, but its library metadata could not be saved. Retry verification.' })
    }
    const media = {
      id: mediaId,
      jobId: job.id,
      batchId: job.batch_id,
      filename: job.filename,
      mimeType: savedMimeType,
      size: job.file_size,
      checksum: job.checksum,
      providerChecksum: providerFile.providerChecksum ?? null,
      providerChecksumType: providerFile.providerChecksumType ?? null,
      provider: job.provider,
      accountId: job.account_id,
      accountEmail: job.account_email,
      providerFileId: providerFile.id,
      folder: providerFile.folder,
      uploadedAt: now,
      verificationStatus: 'verified',
    }
    return jsonResponse(200, { media, job: { id: job.id, status: 'Completed' } })
  } catch (error) {
    if (error instanceof ProviderError &&
      (error.status === 401 || error.status === 403 || error.code === 'invalid_grant')) {
      await markAccountStatus(providerAccountForJob(job), env, 'reconnect_required')
      return jsonResponse(401, { error: 'Storage authorization expired. Reconnect this account to verify the upload.' })
    }
    console.error('Provider upload verification failed')
    return jsonResponse(502, { error: 'Provider upload could not be verified' })
  }
}

async function cancelUpload(request, env, jobId) {
  const auth = await authenticateWrite(request, env)
  if (auth.response) return auth.response
  const job = await loadOwnedJob(auth.user.id, jobId, env)
  if (!job) return jsonResponse(404, { error: 'Upload job not found' })
  if (job.status === 'Completed') return jsonResponse(409, { error: 'A completed upload cannot be cancelled' })
  if (['Failed', 'Cancelled'].includes(job.status)) {
    return jsonResponse(200, { status: job.status, remoteSessionMayExpire: true })
  }
  await env.DB.prepare(`
    UPDATE upload_jobs SET status='Cancelled', session_data=NULL, session_expires_at=NULL,
      error='Cancelled by the user'
    WHERE user_id=? AND id=? AND status IN ('Preparing', 'Uploading', 'Verifying')
  `).bind(auth.user.id, job.id).run()
  await updateBatchStatus(env, auth.user.id, job.batch_id)
  return jsonResponse(200, { status: 'Cancelled', remoteSessionMayExpire: true })
}

async function failUpload(request, env, jobId) {
  const auth = await authenticateWrite(request, env)
  if (auth.response) return auth.response
  const job = await loadOwnedJob(auth.user.id, jobId, env)
  if (!job) return jsonResponse(404, { error: 'Upload job not found' })
  if (job.status === 'Completed' || job.status === 'Cancelled') {
    return jsonResponse(409, { error: 'Upload is no longer active' })
  }
  await env.DB.prepare(`
    UPDATE upload_jobs SET status='Failed',
      error='Direct transfer interrupted. Select the original file to resume.'
    WHERE user_id=? AND id=? AND status IN ('Preparing', 'Uploading', 'Verifying')
  `).bind(auth.user.id, job.id).run()
  await updateBatchStatus(env, auth.user.id, job.batch_id)
  return jsonResponse(200, { status: 'Failed', resumable: Boolean(job.session_data) })
}

async function getOwnedMedia(userId, mediaId, env) {
  const uploaded = await env.DB.prepare(`
    SELECT media.*, accounts.provider AS account_provider, accounts.email AS account_email,
      accounts.status AS account_status, accounts.token_data, accounts.provider_user_id
    FROM media
    JOIN accounts ON accounts.id=media.account_id AND accounts.user_id=media.user_id
    WHERE media.user_id=? AND media.id=? AND media.verification_status='verified'
  `).bind(userId, mediaId).first()
  if (uploaded) return { ...uploaded, is_indexed: 0 }
  return env.DB.prepare(`
    SELECT provider_files.id, provider_files.user_id, provider_files.provider,
      provider_files.account_id, provider_files.provider_file_id,
      accounts.provider AS account_provider, accounts.email AS account_email,
      accounts.status AS account_status, accounts.token_data, accounts.provider_user_id,
      1 AS is_indexed
    FROM provider_files
    JOIN accounts ON accounts.id=provider_files.account_id AND accounts.user_id=provider_files.user_id
    WHERE provider_files.user_id=? AND provider_files.id=?
      AND provider_files.is_deleted=0 AND provider_files.is_folder=0
  `).bind(userId, mediaId).first()
}

function safeProviderLink(provider, value) {
  const link = safeHttpsUrl(value)
  if (!link) return ''
  const hostname = new URL(link).hostname.toLowerCase()
  if (provider === 'google' &&
    (hostname === 'drive.google.com' || hostname === 'docs.google.com' ||
      hostname === 'drive.usercontent.google.com')) return link
  if (provider === 'onedrive' &&
    (hostname.endsWith('.sharepoint.com') || hostname.endsWith('.1drv.com') ||
      hostname === '1drv.ms')) return link
  if (provider === 'dropbox' &&
    (hostname === 'dropbox.com' || hostname.endsWith('.dropbox.com') ||
      hostname.endsWith('.dropboxusercontent.com'))) return link
  return ''
}

async function providerDownloadLink(media, env) {
  const token = await refreshAccessToken({
    ...media,
    provider: media.account_provider,
    id: media.account_id,
  }, env)
  if (media.provider === 'google') {
    const endpoint = `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(media.provider_file_id)}?fields=id,webContentLink,trashed`
    const { body } = await providerJson(endpoint, {
      headers: { authorization: `Bearer ${token.access_token}` },
    })
    if (!body.id || body.trashed) throw new ProviderError(404)
    const url = safeProviderLink('google', body.webContentLink)
    if (!url) throw new ProviderError(501)
    return { url, expiresAt: null, provider: 'google' }
  }
  if (media.provider === 'onedrive') {
    const endpoint = `https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(media.provider_file_id)}?$select=id,@microsoft.graph.downloadUrl`
    const { body } = await providerJson(endpoint, {
      headers: { authorization: `Bearer ${token.access_token}` },
    })
    const url = safeProviderLink('onedrive', body['@microsoft.graph.downloadUrl'])
    if (!body.id || !url) throw new ProviderError(502)
    return { url, expiresAt: null, provider: 'onedrive' }
  }
  const { body } = await providerJson('https://api.dropboxapi.com/2/files/get_temporary_link', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token.access_token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ path: media.provider_file_id }),
  })
  const url = safeProviderLink('dropbox', body.link)
  if (!url) throw new ProviderError(502)
  return { url, expiresAt: null, provider: 'dropbox' }
}

async function mediaLink(request, env, mediaId) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  const media = await getOwnedMedia(auth.user.id, mediaId, env)
  if (!media) return jsonResponse(404, { error: 'Library file not found' })
  try {
    const link = await providerDownloadLink(media, env)
    return jsonResponse(200, link)
  } catch (error) {
    if (error instanceof ProviderError && error.status === 501) {
      return jsonResponse(501, { error: 'This provider does not offer a safe direct download link for this file' })
    }
    console.error('Provider download link could not be created')
    return jsonResponse(502, { error: 'Provider download link could not be created' })
  }
}

async function deleteProviderFile(media, env) {
  const account = {
    id: media.account_id,
    user_id: media.user_id,
    provider: media.account_provider,
    token_data: media.token_data,
  }
  const token = await refreshAccessToken(account, env)
  if (media.provider === 'google') {
    await providerJson(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(media.provider_file_id)}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${token.access_token}` },
    })
    return
  }
  if (media.provider === 'onedrive') {
    await providerJson(`https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(media.provider_file_id)}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${token.access_token}` },
    })
    return
  }
  await providerJson('https://api.dropboxapi.com/2/files/delete_v2', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token.access_token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ path: media.provider_file_id }),
  })
}

async function deleteMedia(request, env, mediaId) {
  const auth = await authenticateWrite(request, env)
  if (auth.response) return auth.response
  const media = await getOwnedMedia(auth.user.id, mediaId, env)
  if (!media) return jsonResponse(404, { error: 'Library file not found' })
  if (media.is_indexed) {
    return jsonResponse(409, { error: 'This file is indexed from its provider and cannot be removed through the upload library.' })
  }
  const body = await parseJson(request)
  if (body?.deleteFromProvider === true) {
    try {
      await deleteProviderFile(media, env)
    } catch {
      return jsonResponse(502, { error: 'The provider did not confirm file deletion. Tlotlang metadata was not removed.' })
    }
  } else if (body?.deleteFromProvider !== false) {
    return jsonResponse(400, { error: 'Choose whether to delete the provider file or only remove Tlotlang metadata' })
  }
  try {
    await env.DB.prepare('DELETE FROM media WHERE user_id=? AND id=?')
      .bind(auth.user.id, mediaId).run()
  } catch {
    return jsonResponse(503, { error: 'The provider operation completed, but Tlotlang metadata could not be updated' })
  }
  return jsonResponse(200, {
    removed: true,
    providerFileDeleted: body.deleteFromProvider === true,
  })
}

export async function handleUploadRequest(request, env) {
  const { pathname } = new URL(request.url)
  const { method } = request

  if (pathname === '/api/uploads/plan') {
    if (method !== 'POST') return jsonResponse(405, { error: 'Method not allowed' })
    const limited = await rateLimit(request, env, 30, 15 * 60 * 1000, 'uploads:plan')
    return limited ?? planUploads(request, env)
  }
  if (pathname === '/api/uploads/batches') {
    if (method !== 'POST') return jsonResponse(405, { error: 'Method not allowed' })
    const limited = await rateLimit(request, env, 30, 15 * 60 * 1000, 'uploads:batches')
    return limited ?? createBatch(request, env)
  }

  const uploadMatch = pathname.match(/^\/api\/uploads\/([^/]+)\/(session|chunk|progress|complete|cancel|failed|verify)$/)
  if (uploadMatch) {
    let jobId
    try {
      jobId = decodeURIComponent(uploadMatch[1])
    } catch {
      return jsonResponse(400, { error: 'Upload job ID is invalid' })
    }
    const [, , action] = uploadMatch
    const requiredMethod = action === 'session' ? 'POST'
      : action === 'progress' ? 'POST'
        : action === 'complete' ? 'POST'
          : 'POST'
    if (method !== requiredMethod) return jsonResponse(405, { error: 'Method not allowed' })
    const limit = action === 'session' ? 60 : action === 'failed' ? 20
      : action === 'chunk' ? 600 : 120
    const limited = await rateLimit(request, env, limit, 15 * 60 * 1000, `uploads:${action}`)
    if (limited) return limited
    if (action === 'session') return getUploadSession(request, env, jobId)
    if (action === 'chunk') return uploadDropboxChunk(request, env, jobId)
    if (action === 'progress') return saveUploadProgress(request, env, jobId)
    if (action === 'complete') return completeUpload(request, env, jobId)
    if (action === 'cancel') return cancelUpload(request, env, jobId)
    if (action === 'failed') return failUpload(request, env, jobId)
    return completeUpload(request, env, jobId, true)
  }

  const mediaMatch = pathname.match(/^\/api\/media\/([^/]+)(?:\/(link|content|download))?$/)
  if (mediaMatch) {
    let mediaId
    try {
      mediaId = decodeURIComponent(mediaMatch[1])
    } catch {
      return jsonResponse(400, { error: 'Media ID is invalid' })
    }
    const suffix = mediaMatch[2] ?? ''
    if (suffix === 'link' && method === 'GET') {
      const limited = await rateLimit(request, env, 60, 15 * 60 * 1000, 'media:link')
      return limited ?? mediaLink(request, env, mediaId)
    }
    if (suffix === 'content' || suffix === 'download') {
      return jsonResponse(410, { error: 'Media is never streamed through the API. Request a provider download link instead.' })
    }
    if (!suffix && method === 'DELETE') {
      const limited = await rateLimit(request, env, 20, 60 * 60 * 1000, 'media:delete')
      return limited ?? deleteMedia(request, env, mediaId)
    }
    if (suffix || method !== 'DELETE') return jsonResponse(405, { error: 'Method not allowed' })
  }
  return null
}
