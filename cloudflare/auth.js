import {
  constantTimeEqual,
  decodeBase64Url,
  dummyPasswordHash,
  hashPassword,
  randomToken,
  sha256Hex,
  verifyPassword,
} from './auth-crypto.js'
import { providerName, providerSummary } from './provider-config.js'

const sessionLifetimeMs = 12 * 60 * 60 * 1000
const emailTokenLifetimeMs = 24 * 60 * 60 * 1000
const resetTokenLifetimeMs = 60 * 60 * 1000
const recoveryCodeLifetimeMs = 90 * 24 * 60 * 60 * 1000
const googleStateLifetimeMs = 10 * 60 * 1000
const recentAuthenticationLifetimeMs = 10 * 60 * 1000
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const inviteOnlyBetaEmails = new Set([
  'ramatlotlogalaletsang@gmail.com',
  'sebakokgosi@gmail.com',
])
const passwordAuthRoutes = new Set([
  'POST /api/auth/register',
  'POST /api/auth/verify-email',
  'POST /api/auth/login',
  'POST /api/auth/password/forgot',
  'POST /api/auth/password/reset',
  'POST /api/auth/password/recover',
  'POST /api/auth/recovery-codes',
])
const passwordAuthDisabledMessage =
  'Email/password registration, sign-in, and recovery are disabled during the invite-only Google beta.'

export function jsonResponse(status, body, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-type': 'application/json; charset=utf-8',
      ...headers,
    },
  })
}

function cookieValue(request, name) {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const separator = part.indexOf('=')
    if (separator < 0) continue
    if (part.slice(0, separator).trim() === name) return part.slice(separator + 1).trim()
  }
  return ''
}

function cookie(name, value, request, maxAge, cookiePath = '/') {
  const attributes = [`${name}=${value}`, `Path=${cookiePath}`, 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAge}`]
  if (new URL(request.url).protocol === 'https:') attributes.push('Secure')
  return attributes.join('; ')
}

function clearCookie(name, request, cookiePath = '/') {
  return cookie(name, '', request, 0, cookiePath)
}

function appendCookie(response, value) {
  response.headers.append('set-cookie', value)
  return response
}

function appBaseUrl(request, env) {
  const configured = env.APP_BASE_URL
  if (typeof configured === 'string' && configured) return configured.replace(/\/+$/, '')
  return new URL(request.url).origin
}

function emailDeliveryConfigured(env) {
  return typeof env.EMAIL_DELIVERY?.fetch === 'function'
}

async function sendEmail(env, message) {
  if (!emailDeliveryConfigured(env)) return false
  try {
    const response = await env.EMAIL_DELIVERY.fetch(new Request('https://email-delivery/send', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(message),
    }))
    return response.ok
  } catch {
    return false
  }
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

export async function rateLimit(request, env, limit, windowMs, routeKey = new URL(request.url).pathname) {
  const now = Date.now()
  const windowStart = Math.floor(now / windowMs) * windowMs
  const clientIp = request.headers.get('cf-connecting-ip') ?? 'unknown'
  const session = cookieValue(request, 'nimbus_session')
  let identity = `ip:${clientIp}`
  if (session) {
    const activeSession = await env.DB.prepare(`
      SELECT user_id FROM sessions WHERE token_hash=? AND expires_at>?
    `).bind(await sha256Hex(session), now).first()
    if (activeSession) identity = `user:${activeSession.user_id}`
  }
  const bucket = await sha256Hex(`${routeKey}:${identity}:${windowStart}`)

  const row = await env.DB.prepare(`
    INSERT INTO auth_rate_limits(bucket, window_start, attempts)
    VALUES (?, ?, 1)
    ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1
    RETURNING attempts
  `).bind(bucket, windowStart).first()

  if (row.attempts <= limit) return null
  return jsonResponse(429, { error: 'Too many authentication attempts. Try again later.' }, {
    'retry-after': String(Math.max(1, Math.ceil((windowStart + windowMs - now) / 1000))),
  })
}

export async function authenticate(request, env) {
  const rawToken = cookieValue(request, 'nimbus_session')
  if (!rawToken) return { response: jsonResponse(401, { error: 'Authentication required' }) }

  const tokenHash = await sha256Hex(rawToken)
  const session = await env.DB.prepare(`
    SELECT sessions.token_hash, sessions.user_id, sessions.csrf_token, sessions.created_at, sessions.expires_at,
      users.email, users.full_name, users.email_verified_at, users.disabled_at
    FROM sessions JOIN users ON users.id=sessions.user_id
    WHERE sessions.token_hash=?
  `).bind(tokenHash).first()
  if (!session || session.expires_at <= Date.now() || session.disabled_at !== null || session.email_verified_at === null) {
    if (session) await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(tokenHash).run()
    return { response: jsonResponse(401, { error: 'Session expired or account unavailable' }) }
  }

  return {
    session,
    user: {
      id: session.user_id,
      email: session.email,
      fullName: session.full_name,
      emailVerifiedAt: session.email_verified_at,
    },
  }
}

async function createSession(request, env, userId) {
  const rawToken = randomToken()
  const csrfToken = randomToken()
  const now = Date.now()
  await env.DB.prepare(`
    INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?)
  `).bind(await sha256Hex(rawToken), userId, csrfToken, now, now + sessionLifetimeMs).run()
  return {
    csrfToken,
    cookie: cookie('nimbus_session', rawToken, request, Math.floor(sessionLifetimeMs / 1000)),
  }
}

function csrfValid(provided, expected) {
  return typeof provided === 'string' && constantTimeEqual(provided, expected)
}

export async function requireCsrf(request, session) {
  const provided = request.headers.get('x-csrf-token')
  return csrfValid(provided, session.csrf_token)
}

function betaAllowlistIsValid(value) {
  if (typeof value !== 'string') return false
  const configured = value.split(',').map(email => email.trim().toLowerCase())
  const configuredSet = new Set(configured)
  return configured.length === inviteOnlyBetaEmails.size &&
    configuredSet.size === inviteOnlyBetaEmails.size &&
    [...inviteOnlyBetaEmails].every(email => configuredSet.has(email))
}

function googleAuthCallbackIsValid(env, requestUrl) {
  if (typeof env.GOOGLE_AUTH_REDIRECT_URI !== 'string') return false
  try {
    const callback = new URL(env.GOOGLE_AUTH_REDIRECT_URI)
    const request = new URL(requestUrl)
    const secureOrigin = callback.protocol === 'https:' ||
      (callback.protocol === 'http:' && callback.hostname === 'localhost')
    return secureOrigin &&
      callback.origin === request.origin &&
      callback.pathname === '/api/auth/google/callback' &&
      callback.search === '' &&
      callback.hash === ''
  } catch {
    return false
  }
}

export function googleAuthConfigured(env, requestUrl) {
  return typeof env?.GOOGLE_AUTH_CLIENT_ID === 'string' &&
    env.GOOGLE_AUTH_CLIENT_ID.length > 0 &&
    typeof env.GOOGLE_AUTH_CLIENT_SECRET === 'string' &&
    env.GOOGLE_AUTH_CLIENT_SECRET.length > 0 &&
    betaAllowlistIsValid(env.BETA_EMAIL_ALLOWLIST) &&
    googleAuthCallbackIsValid(env, requestUrl)
}

async function getGoogleClaims(idToken, expectedNonce, clientId) {
  const parts = idToken.split('.')
  if (parts.length !== 3) throw new Error('Invalid Google identity token')
  const [encodedHeader, encodedPayload, encodedSignature] = parts
  let header
  let claims
  try {
    header = JSON.parse(new TextDecoder().decode(decodeBase64Url(encodedHeader)))
    claims = JSON.parse(new TextDecoder().decode(decodeBase64Url(encodedPayload)))
  } catch {
    throw new Error('Invalid Google identity token')
  }
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new Error('Unsupported Google identity token')

  const response = await fetch('https://www.googleapis.com/oauth2/v3/certs', {
    signal: AbortSignal.timeout(10_000),
  })
  if (!response.ok) throw new Error('Google signing keys are unavailable')
  const certificateSet = await response.json()
  const jwk = certificateSet.keys?.find(key => key.kid === header.kid && key.kty === 'RSA')
  if (!jwk) throw new Error('Google signing key not found')
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify'],
  )
  const signatureValid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    publicKey,
    decodeBase64Url(encodedSignature),
    new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`),
  )
  const now = Math.floor(Date.now() / 1000)
  const audienceValid = claims.aud === clientId ||
    (Array.isArray(claims.aud) && claims.aud.includes(clientId) &&
      (claims.aud.length === 1
        ? claims.azp === undefined || claims.azp === clientId
        : claims.azp === clientId))
  if (!signatureValid || !['accounts.google.com', 'https://accounts.google.com'].includes(claims.iss) ||
    !audienceValid || typeof claims.sub !== 'string' || !claims.sub ||
    claims.nonce !== expectedNonce || !Number.isFinite(claims.exp) || claims.exp <= now ||
    !Number.isFinite(claims.iat) || claims.iat > now + 60 || claims.email_verified !== true ||
    typeof claims.email !== 'string' || !emailPattern.test(claims.email) ||
    typeof claims.name !== 'string' || !claims.name.trim()) {
    throw new Error('Google identity token validation failed')
  }
  return claims
}

function redirectToApp(request, env, error) {
  const destination = new URL(appBaseUrl(request, env))
  if (error) destination.searchParams.set('auth_error', error)
  return new Response(null, {
    status: 302,
    headers: {
      'cache-control': 'no-store',
      location: destination.toString(),
    },
  })
}

async function startGoogleAuth(request, env) {
  if (!googleAuthConfigured(env, request.url)) {
    return jsonResponse(503, { error: 'Invite-only Google sign-in is not configured' })
  }
  const clientId = env.GOOGLE_AUTH_CLIENT_ID

  const state = randomToken()
  const nonce = randomToken()
  const now = Date.now()
  await env.DB.prepare('DELETE FROM google_auth_states WHERE expires_at<=?').bind(now).run()
  await env.DB.prepare(`
    INSERT INTO google_auth_states(state_hash, nonce, expires_at) VALUES (?, ?, ?)
  `).bind(await sha256Hex(state), nonce, now + googleStateLifetimeMs).run()

  const callback = env.GOOGLE_AUTH_REDIRECT_URI
  const authorization = new URL('https://accounts.google.com/o/oauth2/v2/auth')
  authorization.searchParams.set('client_id', clientId)
  authorization.searchParams.set('redirect_uri', callback)
  authorization.searchParams.set('response_type', 'code')
  authorization.searchParams.set('scope', 'openid email profile')
  authorization.searchParams.set('state', state)
  authorization.searchParams.set('nonce', nonce)
  const response = new Response(null, {
    status: 302,
    headers: { 'cache-control': 'no-store', location: authorization.toString() },
  })
  return appendCookie(response, cookie('nimbus_google_state', state, request, 600, '/api/auth/google/callback'))
}

async function completeGoogleAuth(request, env) {
  const url = new URL(request.url)
  const state = url.searchParams.get('state') ?? ''
  const cookieState = cookieValue(request, 'nimbus_google_state')
  const stateHash = state && cookieState && constantTimeEqual(state, cookieState)
    ? await sha256Hex(state)
    : ''
  const saved = stateHash
    ? await env.DB.prepare('SELECT nonce, expires_at FROM google_auth_states WHERE state_hash=?')
      .bind(stateHash).first()
    : null
  if (stateHash) await env.DB.prepare('DELETE FROM google_auth_states WHERE state_hash=?').bind(stateHash).run()

  const responseWithClearedCookie = response => appendCookie(
    response,
    clearCookie('nimbus_google_state', request, '/api/auth/google/callback'),
  )
  if (!saved || saved.expires_at <= Date.now()) return responseWithClearedCookie(redirectToApp(request, env, 'google_state'))
  if (url.searchParams.has('error') || !url.searchParams.get('code')) {
    return responseWithClearedCookie(redirectToApp(request, env, 'google_cancelled'))
  }

  if (!googleAuthConfigured(env, request.url)) {
    return responseWithClearedCookie(redirectToApp(request, env, 'google_failed'))
  }

  try {
    const clientId = env.GOOGLE_AUTH_CLIENT_ID
    const clientSecret = env.GOOGLE_AUTH_CLIENT_SECRET
    const callback = env.GOOGLE_AUTH_REDIRECT_URI
    const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: url.searchParams.get('code'),
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: callback,
        grant_type: 'authorization_code',
      }),
      signal: AbortSignal.timeout(10_000),
    })
    if (!tokenResponse.ok) throw new Error('Google token exchange failed')
    const tokenBody = await tokenResponse.json()
    if (typeof tokenBody.id_token !== 'string') throw new Error('Google did not return an ID token')
    const claims = await getGoogleClaims(tokenBody.id_token, saved.nonce, clientId)
    const email = claims.email.trim().toLowerCase()
    if (!betaAllowlistIsValid(env.BETA_EMAIL_ALLOWLIST) || !inviteOnlyBetaEmails.has(email)) {
      return responseWithClearedCookie(redirectToApp(request, env, 'beta_not_invited'))
    }
    const subject = await env.DB.prepare(`
      SELECT user_id FROM authentication_accounts WHERE provider='google' AND provider_subject=?
    `).bind(claims.sub).first()

    let userId = subject?.user_id
    if (!userId) {
      const existing = await env.DB.prepare('SELECT id FROM users WHERE email=?').bind(email).first()
      if (existing) {
        return responseWithClearedCookie(redirectToApp(request, env, 'google_account_exists'))
      }
      userId = randomToken(16)
      const now = Date.now()
      await env.DB.batch([
        env.DB.prepare(`
          INSERT INTO users(id, email, full_name, email_verified_at, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?)
        `).bind(userId, email, claims.name.trim().slice(0, 100), now, now, now),
        env.DB.prepare(`
          INSERT INTO authentication_accounts(provider, provider_subject, user_id, created_at)
          VALUES ('google', ?, ?, ?)
        `).bind(claims.sub, userId, now),
      ])
    }

    const user = await env.DB.prepare(`
      SELECT id, disabled_at, email_verified_at FROM users WHERE id=?
    `).bind(userId).first()
    if (!user || user.disabled_at !== null || user.email_verified_at === null) {
      return responseWithClearedCookie(redirectToApp(request, env, 'account_unavailable'))
    }
    const session = await createSession(request, env, userId)
    const response = redirectToApp(request, env)
    response.headers.append('set-cookie', session.cookie)
    return responseWithClearedCookie(response)
  } catch {
    console.error('Google sign-in failed')
    return responseWithClearedCookie(redirectToApp(request, env, 'google_failed'))
  }
}

async function register(request, env) {
  const body = await parseJson(request)
  const name = typeof body?.fullName === 'string' ? body.fullName.trim() : ''
  const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : ''
  const password = body?.password
  if (!name || name.length > 100 || !emailPattern.test(email) || email.length > 254) {
    return jsonResponse(400, { error: 'Enter a valid name and email address' })
  }
  if (typeof password !== 'string' || password.length < 12 || password.length > 1024) {
    return jsonResponse(400, { error: 'Password must be at least 12 characters' })
  }
  if (password !== body.confirmPassword) return jsonResponse(400, { error: 'Passwords do not match' })
  if (!emailDeliveryConfigured(env)) {
    return jsonResponse(503, { error: 'Registration requires a configured email delivery service; no account was created.' })
  }

  const existing = await env.DB.prepare('SELECT id, email_verified_at, disabled_at FROM users WHERE email=?')
    .bind(email).first()
  if (existing && (existing.email_verified_at !== null || existing.disabled_at !== null)) {
    return jsonResponse(202, { message: 'If that address can be registered, a verification link will be sent.' })
  }

  const passwordHash = await hashPassword(password)
  const now = Date.now()
  const createdUser = !existing
  const userId = existing?.id ?? randomToken(16)
  if (existing) {
    await env.DB.prepare('UPDATE users SET full_name=?, password_hash=?, updated_at=? WHERE id=?')
      .bind(name, passwordHash, now, userId).run()
  } else {
    await env.DB.prepare(`
      INSERT INTO users(id, email, full_name, password_hash, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(userId, email, name, passwordHash, now, now).run()
  }

  const token = randomToken()
  const tokenHash = await sha256Hex(token)
  await env.DB.prepare('DELETE FROM email_verification_tokens WHERE user_id=?').bind(userId).run()
  await env.DB.prepare(`
    INSERT INTO email_verification_tokens(token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)
  `).bind(tokenHash, userId, now + emailTokenLifetimeMs, now).run()
  const safeName = name.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;')
  const sent = await sendEmail(env, {
    to: email,
    subject: 'Verify your Tlotlang Private Cloud account',
    html: `<p>Hello ${safeName},</p><p><a href="${appBaseUrl(request, env)}/?verify_email=${encodeURIComponent(token)}">Verify your email address</a></p><p>This link expires in 24 hours. If you did not request this account, ignore this email.</p>`,
  })
  if (!sent) {
    await env.DB.prepare('DELETE FROM email_verification_tokens WHERE user_id=?').bind(userId).run()
    if (createdUser) await env.DB.prepare('DELETE FROM users WHERE id=? AND email_verified_at IS NULL').bind(userId).run()
    return jsonResponse(503, { error: 'Email delivery failed. The account was not activated; try again when delivery is available.' })
  }
  return jsonResponse(202, { message: 'Check your email for a verification link to finish creating your account.' })
}

async function verifyEmail(request, env) {
  const body = await parseJson(request)
  if (typeof body?.token !== 'string' || body.token.length > 256) {
    return jsonResponse(400, { error: 'Verification link is invalid or expired' })
  }
  const tokenHash = await sha256Hex(body.token)
  const saved = await env.DB.prepare(`
    SELECT user_id FROM email_verification_tokens WHERE token_hash=? AND expires_at>?
  `).bind(tokenHash, Date.now()).first()
  if (!saved) return jsonResponse(400, { error: 'Verification link is invalid or expired' })
  const now = Date.now()
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET email_verified_at=?, updated_at=? WHERE id=? AND disabled_at IS NULL')
      .bind(now, now, saved.user_id),
    env.DB.prepare('DELETE FROM email_verification_tokens WHERE user_id=?').bind(saved.user_id),
  ])
  return jsonResponse(200, { message: 'Email verified. You can now sign in.' })
}

async function login(request, env) {
  const body = await parseJson(request)
  const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : ''
  if (!email || typeof body?.password !== 'string' || body.password.length > 1024) {
    return jsonResponse(400, { error: 'Enter your email and password' })
  }
  const user = await env.DB.prepare(`
    SELECT id, email, full_name, password_hash, email_verified_at, disabled_at
    FROM users WHERE email=?
  `).bind(email).first()
  const password = await verifyPassword(body.password, user?.password_hash ?? dummyPasswordHash)
  if (!user || user.disabled_at !== null || !password.valid) {
    return jsonResponse(401, { error: 'Invalid email or password' })
  }
  if (user.email_verified_at === null) return jsonResponse(403, { error: 'Verify your email address before signing in' })
  if (password.needsUpgrade) {
    const upgradedHash = await hashPassword(body.password)
    await env.DB.prepare('UPDATE users SET password_hash=?, updated_at=? WHERE id=? AND password_hash=?')
      .bind(upgradedHash, Date.now(), user.id, user.password_hash).run()
  }
  const session = await createSession(request, env, user.id)
  const response = jsonResponse(200, {
    csrfToken: session.csrfToken,
    user: { email: user.email, fullName: user.full_name },
  })
  return appendCookie(response, session.cookie)
}

async function forgotPassword(request, env) {
  const body = await parseJson(request)
  const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : ''
  if (!emailPattern.test(email) || email.length > 254) return jsonResponse(400, { error: 'Enter a valid email address' })
  if (!emailDeliveryConfigured(env)) {
    return jsonResponse(503, { error: 'Password recovery is unavailable until an email delivery service is configured.' })
  }
  const user = await env.DB.prepare(`
    SELECT id, email FROM users WHERE email=? AND email_verified_at IS NOT NULL AND disabled_at IS NULL AND password_hash IS NOT NULL
  `).bind(email).first()
  if (user) {
    const token = randomToken()
    const now = Date.now()
    await env.DB.prepare('DELETE FROM password_reset_tokens WHERE user_id=?').bind(user.id).run()
    await env.DB.prepare(`
      INSERT INTO password_reset_tokens(token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)
    `).bind(await sha256Hex(token), user.id, now + resetTokenLifetimeMs, now).run()
    const sent = await sendEmail(env, {
      to: user.email,
      subject: 'Reset your Tlotlang Private Cloud password',
      html: `<p><a href="${appBaseUrl(request, env)}/?reset_password=${encodeURIComponent(token)}">Choose a new password</a></p><p>This link expires in one hour. If you did not request a reset, ignore this email.</p>`,
    })
    if (!sent) {
      await env.DB.prepare('DELETE FROM password_reset_tokens WHERE user_id=?').bind(user.id).run()
      return jsonResponse(503, { error: 'Email delivery failed. Password recovery is temporarily unavailable.' })
    }
  }
  return jsonResponse(200, { message: 'If an eligible account exists, a password reset email will arrive shortly.' })
}

async function resetPassword(request, env) {
  const body = await parseJson(request)
  if (typeof body?.token !== 'string' || body.token.length > 256) {
    return jsonResponse(400, { error: 'Reset link is invalid or expired' })
  }
  if (typeof body.password !== 'string' || body.password.length < 12 || body.password.length > 1024) {
    return jsonResponse(400, { error: 'Password must be at least 12 characters' })
  }
  if (body.password !== body.confirmPassword) return jsonResponse(400, { error: 'Passwords do not match' })
  const tokenHash = await sha256Hex(body.token)
  const saved = await env.DB.prepare(`
    SELECT user_id FROM password_reset_tokens WHERE token_hash=? AND expires_at>?
  `).bind(tokenHash, Date.now()).first()
  if (!saved) return jsonResponse(400, { error: 'Reset link is invalid or expired' })
  const passwordHash = await hashPassword(body.password)
  const now = Date.now()
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET password_hash=?, updated_at=? WHERE id=? AND disabled_at IS NULL')
      .bind(passwordHash, now, saved.user_id),
    env.DB.prepare('DELETE FROM password_reset_tokens WHERE user_id=?').bind(saved.user_id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id=?').bind(saved.user_id),
    env.DB.prepare('DELETE FROM password_recovery_codes WHERE user_id=?').bind(saved.user_id),
  ])
  return jsonResponse(200, { message: 'Password updated. Sign in with your new password.' })
}

async function authSession(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  return jsonResponse(200, {
    authenticated: true,
    csrfToken: auth.session.csrf_token,
    user: auth.user,
  })
}

async function logout(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  if (!await requireCsrf(request, auth.session)) return jsonResponse(403, { error: 'CSRF validation failed' })
  await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(auth.session.token_hash).run()
  const response = new Response(null, {
    status: 204,
    headers: { 'cache-control': 'no-store' },
  })
  return appendCookie(response, clearCookie('nimbus_session', request))
}

function indexedFolderPath(file, folderRows) {
  if (file.provider !== 'google') return file.folderPath || '/'
  const segments = []
  const visited = new Set()
  let folderId = file.folderId
  while (folderId && segments.length < 32 && !visited.has(folderId)) {
    visited.add(folderId)
    const folder = folderRows.get(`${file.accountId}:${folderId}`)
    if (!folder) break
    segments.unshift(folder.filename)
    folderId = folder.folderId
  }
  return segments.length ? `/${segments.join('/')}` : '/'
}

async function bootstrap(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  const userId = auth.user.id
  const [accounts, media, providerFiles, jobs, preference] = await Promise.all([
    env.DB.prepare(`
      SELECT id, provider, email, display_name AS displayName, storage_total AS storageTotal,
        storage_used AS storageUsed, storage_available AS storageAvailable,
        last_synced_at AS lastSyncedAt, files_sync_status AS filesSyncStatus,
        files_synced_at AS filesSyncedAt, files_sync_error AS filesSyncError, status
      FROM accounts WHERE user_id=? ORDER BY provider, email
    `).bind(userId).all(),
    env.DB.prepare(`
      SELECT media.id, media.original_filename AS filename, media.mime_type AS mimeType,
        media.file_size AS size, media.checksum, media.provider, media.account_id AS accountId,
        media.provider_file_id AS providerFileId, media.folder, media.uploaded_at AS uploadedAt,
        media.verification_status AS verificationStatus,
        media.provider_checksum AS providerChecksum,
        media.provider_checksum_type AS providerChecksumType,
        accounts.email AS accountEmail
      FROM media JOIN accounts ON accounts.id=media.account_id AND accounts.user_id=media.user_id
      WHERE media.user_id=? ORDER BY media.uploaded_at DESC
    `).bind(userId).all(),
    env.DB.prepare(`
      SELECT provider_files.id, provider_files.account_id AS accountId, provider_files.provider,
        provider_files.provider_file_id AS providerFileId,
        name AS filename, mime_type AS mimeType, file_size AS size, folder_id AS folderId,
        folder_path AS folderPath, provider_checksum AS providerChecksum,
        provider_checksum_type AS providerChecksumType, modified_at AS modifiedAt,
        is_folder AS isFolder, indexed_at AS indexedAt, accounts.email AS accountEmail
      FROM provider_files
      JOIN accounts ON accounts.id=provider_files.account_id AND accounts.user_id=provider_files.user_id
      WHERE provider_files.user_id=? AND provider_files.is_deleted=0
      ORDER BY provider_files.modified_at DESC
    `).bind(userId).all(),
    env.DB.prepare(`
      SELECT jobs.id, jobs.batch_id AS batchId, jobs.filename, jobs.mime_type AS mimeType,
        jobs.file_size AS size, jobs.checksum, jobs.status, jobs.bytes_transferred AS bytesTransferred,
        jobs.error, jobs.started_at AS startedAt, jobs.completed_at AS completedAt,
        jobs.account_id AS accountId, jobs.group_name AS groupName, jobs.provider_file_id AS providerFileId,
        jobs.session_data IS NOT NULL AS resumable,
        accounts.provider, accounts.email AS accountEmail
      FROM upload_jobs jobs JOIN accounts ON accounts.id=jobs.account_id AND accounts.user_id=jobs.user_id
      WHERE jobs.user_id=? ORDER BY jobs.started_at DESC LIMIT 500
    `).bind(userId).all(),
    env.DB.prepare(`
      SELECT preferences.default_account_id AS defaultUploadAccountId
      FROM user_preferences preferences
      JOIN accounts ON accounts.id=preferences.default_account_id
        AND accounts.user_id=preferences.user_id AND accounts.status='connected'
      WHERE preferences.user_id=?
    `).bind(userId).first(),
  ])
  const folders = new Map(providerFiles.results
    .filter(file => file.isFolder)
    .map(file => [`${file.accountId}:${file.providerFileId}`, file]))
  const uploadedFileKeys = new Set(media.results.map(file => `${file.accountId}:${file.providerFileId}`))
  const indexedMedia = providerFiles.results
    .filter(file => !file.isFolder && !uploadedFileKeys.has(`${file.accountId}:${file.providerFileId}`))
    .map(file => ({
      id: file.id,
      filename: file.filename,
      mimeType: file.mimeType,
      size: file.size,
      checksum: '',
      provider: file.provider,
      accountId: file.accountId,
      accountEmail: file.accountEmail,
      providerFileId: file.providerFileId,
      folder: indexedFolderPath(file, folders),
      uploadedAt: file.modifiedAt ?? file.indexedAt,
      verificationStatus: 'indexed',
      providerChecksum: file.providerChecksum,
      providerChecksumType: file.providerChecksumType,
      isIndexed: true,
    }))
  return jsonResponse(200, {
    accounts: accounts.results.map(account => ({
      ...account,
      providerName: providerName(account.provider),
      figuresVerified: Boolean(account.lastSyncedAt) && account.status === 'connected',
    })),
    media: [...media.results, ...indexedMedia]
      .map(file => ({ isIndexed: false, ...file }))
      .sort((left, right) => right.uploadedAt - left.uploadedAt),
    jobs: jobs.results,
    providers: providerSummary(env),
    defaultUploadAccountId: preference?.defaultUploadAccountId ?? null,
    providerManagementEnabled: true,
    directUploadsEnabled: true,
    serverTime: Date.now(),
  })
}

async function history(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  const url = new URL(request.url)
  const parsedOffset = Number(url.searchParams.get('offset') ?? 0)
  const offset = Number.isSafeInteger(parsedOffset) && parsedOffset >= 0 ? parsedOffset : 0
  const [jobs, count] = await Promise.all([
    env.DB.prepare(`
      SELECT jobs.id, jobs.batch_id AS batchId, jobs.filename, jobs.mime_type AS mimeType,
        jobs.file_size AS size, jobs.checksum, jobs.status, jobs.bytes_transferred AS bytesTransferred,
        jobs.error, jobs.started_at AS startedAt, jobs.completed_at AS completedAt,
        jobs.account_id AS accountId, jobs.group_name AS groupName, jobs.provider_file_id AS providerFileId,
        jobs.session_data IS NOT NULL AS resumable,
        accounts.provider, accounts.email AS accountEmail
      FROM upload_jobs jobs JOIN accounts ON accounts.id=jobs.account_id AND accounts.user_id=jobs.user_id
      WHERE jobs.user_id=? ORDER BY jobs.started_at DESC LIMIT 100 OFFSET ?
    `).bind(auth.user.id, offset).all(),
    env.DB.prepare('SELECT COUNT(*) AS count FROM upload_jobs WHERE user_id=?').bind(auth.user.id).first(),
  ])
  return jsonResponse(200, {
    jobs: jobs.results,
    offset,
    total: count.count,
    hasMore: offset + jobs.results.length < count.count,
  })
}

async function generateRecoveryCodes(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  if (!await requireCsrf(request, auth.session)) return jsonResponse(403, { error: 'CSRF validation failed' })

  const now = Date.now()
  const codes = Array.from({ length: 10 }, () => randomToken(18))
  const statements = [
    env.DB.prepare('DELETE FROM password_recovery_codes WHERE user_id=?').bind(auth.user.id),
    ...await Promise.all(codes.map(async code => env.DB.prepare(`
      INSERT INTO password_recovery_codes(code_hash, user_id, created_at, expires_at)
      VALUES (?, ?, ?, ?)
    `).bind(await sha256Hex(code), auth.user.id, now, now + recoveryCodeLifetimeMs))),
  ]
  await env.DB.batch(statements)
  return jsonResponse(200, {
    codes,
    expiresAt: now + recoveryCodeLifetimeMs,
    message: 'Save these codes somewhere private. Each code works once and is shown only now.',
  })
}

async function recoverPassword(request, env) {
  const body = await parseJson(request)
  if (typeof body?.code !== 'string' || !/^[A-Za-z0-9_-]{20,64}$/.test(body.code)) {
    return jsonResponse(400, { error: 'Enter a valid recovery code and new password' })
  }
  if (typeof body.password !== 'string' || body.password.length < 12 || body.password.length > 1024) {
    return jsonResponse(400, { error: 'Password must be between 12 and 1024 characters' })
  }
  if (body.password !== body.confirmPassword) return jsonResponse(400, { error: 'Passwords do not match' })

  const now = Date.now()
  const codeHash = await sha256Hex(body.code)
  const saved = await env.DB.prepare(`
    SELECT user_id FROM password_recovery_codes
    WHERE code_hash=? AND used_at IS NULL AND expires_at>?
  `).bind(codeHash, now).first()
  if (!saved) return jsonResponse(400, { error: 'Recovery code is invalid, expired, or already used' })

  const passwordHash = await hashPassword(body.password)
  const useId = randomToken()
  const result = await env.DB.batch([
    env.DB.prepare(`
      UPDATE password_recovery_codes SET used_at=?, use_id=?
      WHERE code_hash=? AND user_id=? AND used_at IS NULL AND expires_at>?
    `).bind(now, useId, codeHash, saved.user_id, now),
    env.DB.prepare(`
      UPDATE users SET password_hash=?, updated_at=?
      WHERE id=? AND disabled_at IS NULL
        AND EXISTS (
          SELECT 1 FROM password_recovery_codes
          WHERE code_hash=? AND user_id=? AND use_id=?
        )
    `).bind(passwordHash, now, saved.user_id, codeHash, saved.user_id, useId),
    env.DB.prepare(`
      DELETE FROM sessions WHERE user_id=?
        AND EXISTS (
          SELECT 1 FROM password_recovery_codes
          WHERE code_hash=? AND user_id=? AND use_id=?
        )
    `).bind(saved.user_id, codeHash, saved.user_id, useId),
    env.DB.prepare(`
      DELETE FROM password_recovery_codes WHERE user_id=?
        AND EXISTS (
          SELECT 1 FROM password_recovery_codes
          WHERE code_hash=? AND user_id=? AND use_id=?
        )
    `).bind(saved.user_id, codeHash, saved.user_id, useId),
  ])
  if ((result[1]?.meta?.changes ?? 0) !== 1) {
    return jsonResponse(400, { error: 'Recovery code is invalid, expired, or already used' })
  }
  await env.DB.prepare('DELETE FROM password_reset_tokens WHERE user_id=?').bind(saved.user_id).run()
  return jsonResponse(200, { message: 'Password updated. All sessions were signed out; sign in with your new password.' })
}

async function* accountExportRows(env, userId) {
  const user = await env.DB.prepare(`
    SELECT id, email, full_name AS fullName, email_verified_at AS emailVerifiedAt,
      created_at AS createdAt, updated_at AS updatedAt
    FROM users WHERE id=?
  `).bind(userId).first()
  if (user) yield { type: 'user', data: user }

  const authAccounts = await env.DB.prepare(`
    SELECT provider, provider_subject AS providerSubject, created_at AS createdAt
    FROM authentication_accounts WHERE user_id=? ORDER BY provider, provider_subject
  `).bind(userId).all()
  for (const data of authAccounts.results) yield { type: 'authenticationAccount', data }

  const accounts = await env.DB.prepare(`
    SELECT id, provider, provider_user_id AS providerUserId, email, display_name AS displayName,
      storage_total AS storageTotal, storage_used AS storageUsed, storage_available AS storageAvailable,
      last_synced_at AS lastSyncedAt, status
    FROM accounts WHERE user_id=? ORDER BY id
  `).bind(userId).all()
  for (const data of accounts.results) yield { type: 'storageAccount', data }

  const providerFiles = await env.DB.prepare(`
    SELECT provider, provider_file_id AS providerFileId, name, mime_type AS mimeType,
      file_size AS fileSize, folder_id AS folderId, folder_path AS folderPath,
      is_folder AS isFolder, modified_at AS modifiedAt, is_deleted AS isDeleted,
      provider_checksum AS providerChecksum, provider_checksum_type AS providerChecksumType
    FROM provider_files WHERE user_id=? ORDER BY account_id, provider_file_id
  `).bind(userId).all()
  for (const data of providerFiles.results) yield { type: 'providerFile', data }

  const preference = await env.DB.prepare(`
    SELECT default_account_id AS defaultUploadAccountId, updated_at AS updatedAt
    FROM user_preferences WHERE user_id=?
  `).bind(userId).first()
  if (preference) yield { type: 'preferences', data: preference }

  const batches = await env.DB.prepare(`
    SELECT id, created_at AS createdAt, status FROM upload_batches WHERE user_id=? ORDER BY id
  `).bind(userId).all()
  for (const data of batches.results) yield { type: 'uploadBatch', data }

  for (const [type, query] of [
    ['media', `
      SELECT id, job_id AS jobId, batch_id AS batchId, original_filename AS filename,
        mime_type AS mimeType, file_size AS fileSize, checksum, provider, account_id AS accountId,
        provider_file_id AS providerFileId, folder, uploaded_at AS uploadedAt,
        verification_status AS verificationStatus, provider_checksum AS providerChecksum,
        provider_checksum_type AS providerChecksumType
      FROM media WHERE user_id=? AND id>? ORDER BY id LIMIT 5000
    `],
    ['uploadJob', `
      SELECT id, batch_id AS batchId, filename, mime_type AS mimeType, file_size AS fileSize,
        checksum, account_id AS accountId, group_name AS groupName, provider_file_id AS providerFileId,
        status, bytes_transferred AS bytesTransferred, error, started_at AS startedAt,
        completed_at AS completedAt
      FROM upload_jobs WHERE user_id=? AND id>? ORDER BY id LIMIT 5000
    `],
  ]) {
    let cursor = ''
    while (true) {
      const page = await env.DB.prepare(query).bind(userId, cursor).all()
      if (!page.results.length) break
      for (const data of page.results) {
        yield { type, data }
        cursor = data.id
      }
    }
  }
}

async function exportAccount(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  const iterator = accountExportRows(env, auth.user.id)[Symbol.asyncIterator]()
  const encoder = new TextEncoder()
  const stream = new ReadableStream({
    async pull(controller) {
      try {
        const { value, done } = await iterator.next()
        if (done) controller.close()
        else controller.enqueue(encoder.encode(`${JSON.stringify(value)}\n`))
      } catch (error) {
        controller.error(error)
      }
    },
    async cancel() {
      await iterator.return?.()
    },
  })
  return new Response(stream, {
    status: 200,
    headers: {
      'cache-control': 'no-store',
      'content-disposition': 'attachment; filename="tlotlang-account-export.ndjson"',
      'content-type': 'application/x-ndjson; charset=utf-8',
      'x-content-type-options': 'nosniff',
    },
  })
}

async function deleteAccount(request, env) {
  const auth = await authenticate(request, env)
  if (auth.response) return auth.response
  if (!await requireCsrf(request, auth.session)) return jsonResponse(403, { error: 'CSRF validation failed' })
  if (Date.now() - auth.session.created_at > recentAuthenticationLifetimeMs) {
    return jsonResponse(403, { error: 'Sign in again before deleting your account' })
  }
  const body = await parseJson(request)
  if (typeof body?.confirmEmail !== 'string' ||
    body.confirmEmail !== auth.user.email) {
    return jsonResponse(400, { error: 'Enter your account email exactly to confirm deletion' })
  }
  const result = await env.DB.prepare(`
    DELETE FROM users WHERE id=? AND email=? AND disabled_at IS NULL
  `).bind(auth.user.id, auth.user.email).run()
  if (result.meta.changes !== 1) return jsonResponse(404, { error: 'Account could not be deleted' })
  const response = new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } })
  return appendCookie(response, clearCookie('nimbus_session', request))
}

export async function handleAuthRequest(request, env) {
  const { pathname } = new URL(request.url)
  const route = `${request.method} ${pathname}`
  if (env?.AUTH_MODE !== 'email-password' && passwordAuthRoutes.has(route)) {
    return jsonResponse(403, { error: passwordAuthDisabledMessage })
  }
  const handlers = {
    'POST /api/auth/register': async () => {
      const limited = await rateLimit(request, env, 5, 60 * 60 * 1000)
      return limited ?? register(request, env)
    },
    'POST /api/auth/verify-email': async () => {
      const limited = await rateLimit(request, env, 5, 60 * 60 * 1000)
      return limited ?? verifyEmail(request, env)
    },
    'POST /api/auth/login': async () => {
      const limited = await rateLimit(request, env, 8, 15 * 60 * 1000)
      return limited ?? login(request, env)
    },
    'POST /api/auth/password/forgot': async () => {
      const limited = await rateLimit(request, env, 5, 60 * 60 * 1000)
      return limited ?? forgotPassword(request, env)
    },
    'POST /api/auth/password/reset': async () => {
      const limited = await rateLimit(request, env, 5, 60 * 60 * 1000)
      return limited ?? resetPassword(request, env)
    },
    'POST /api/auth/password/recover': async () => {
      const limited = await rateLimit(request, env, 5, 60 * 60 * 1000)
      return limited ?? recoverPassword(request, env)
    },
    'POST /api/auth/recovery-codes': async () => {
      const limited = await rateLimit(request, env, 2, 60 * 60 * 1000)
      return limited ?? generateRecoveryCodes(request, env)
    },
    'GET /api/auth/google/start': async () => {
      const limited = await rateLimit(request, env, 10, 15 * 60 * 1000)
      return limited ?? startGoogleAuth(request, env)
    },
    'GET /api/auth/google/callback': async () => {
      const limited = await rateLimit(request, env, 20, 60 * 60 * 1000, 'auth:google:callback')
      return limited ?? completeGoogleAuth(request, env)
    },
    'GET /api/auth/session': () => authSession(request, env),
    'POST /api/auth/logout': () => logout(request, env),
    'GET /api/bootstrap': () => bootstrap(request, env),
    'GET /api/history': () => history(request, env),
    'GET /api/account/export': async () => {
      const limited = await rateLimit(request, env, 3, 60 * 60 * 1000)
      return limited ?? exportAccount(request, env)
    },
    'DELETE /api/account': async () => {
      const limited = await rateLimit(request, env, 5, 60 * 60 * 1000)
      return limited ?? deleteAccount(request, env)
    },
  }

  const handler = handlers[route]
  if (handler) return handler()
  const knownPaths = new Set([
    '/api/auth/register',
    '/api/auth/verify-email',
    '/api/auth/login',
    '/api/auth/password/forgot',
    '/api/auth/password/reset',
    '/api/auth/password/recover',
    '/api/auth/recovery-codes',
    '/api/auth/google/start',
    '/api/auth/google/callback',
    '/api/auth/session',
    '/api/auth/logout',
    '/api/bootstrap',
    '/api/history',
    '/api/account/export',
    '/api/account',
  ])
  if (knownPaths.has(pathname)) return jsonResponse(405, { error: 'Method not allowed' })
  return null
}
