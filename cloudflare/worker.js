import { handleAuthRequest } from './auth.js'
import { hasValidEncryptionKey } from './provider-crypto.js'
import { providerSummary } from './provider-config.js'
import { handleProviderRequest } from './providers.js'
import { withApiSecurityHeaders } from './security-headers.js'
import { handleUploadRequest } from './uploads.js'

function jsonResponse(status, body, additionalHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-type': 'application/json; charset=utf-8',
      ...additionalHeaders,
    },
  })
}

export default {
  async fetch(request, env) {
    const response = await handleRequest(request, env)
    return withApiSecurityHeaders(response, request)
  },
  async scheduled(_controller, env) {
    await cleanupExpiredRecords(env)
  },
}

async function handleRequest(request, env) {
  const url = new URL(request.url)
  if (url.pathname === '/api/health') {
    if (request.method !== 'GET') {
      return jsonResponse(405, { error: 'Method not allowed' }, { allow: 'GET' })
    }

    if (typeof env?.DB?.prepare !== 'function') {
      return jsonResponse(503, {
        status: 'error',
        error: 'D1 binding DB is not configured',
      })
    }

    try {
      const result = await env.DB.prepare('SELECT 1 AS ok').first()
      if (result?.ok !== 1) throw new Error('D1 health query returned an unexpected result')
    } catch {
      console.error('D1 health check failed')
      return jsonResponse(503, {
        status: 'error',
        error: 'Database is unavailable',
      })
    }

    return jsonResponse(200, {
      status: 'ok',
      service: 'api',
      database: 'connected',
      emailConfigured: typeof env.EMAIL_DELIVERY?.fetch === 'function',
      googleAuthConfigured: Boolean(env.GOOGLE_AUTH_CLIENT_ID && env.GOOGLE_AUTH_CLIENT_SECRET),
      encryptionConfigured: hasValidEncryptionKey(env),
      providers: providerSummary(env),
    })
  }

  if (typeof env?.DB?.prepare !== 'function') {
    return jsonResponse(503, { status: 'error', error: 'Database is unavailable' })
  }

  try {
    const authResponse = await handleAuthRequest(request, env)
    if (authResponse) return authResponse
    const providerResponse = await handleProviderRequest(request, env)
    if (providerResponse) return providerResponse
    const uploadResponse = await handleUploadRequest(request, env)
    return uploadResponse ?? jsonResponse(404, { error: 'Not found' })
  } catch {
    console.error('API request failed')
    return jsonResponse(500, { error: 'Request could not be completed' })
  }
}

async function cleanupExpiredRecords(env) {
  if (typeof env?.DB?.batch !== 'function') {
    throw new Error('D1 binding DB is not configured for scheduled cleanup')
  }
  const now = Date.now()
  await env.DB.batch([
    env.DB.prepare(`
      UPDATE upload_jobs SET
        session_data=NULL, session_expires_at=NULL,
        status=CASE WHEN status IN ('Preparing', 'Uploading', 'Verifying') THEN 'Failed' ELSE status END,
        error=CASE WHEN status IN ('Preparing', 'Uploading', 'Verifying')
          THEN 'Upload session expired. Select the original file to retry.'
          ELSE error END
      WHERE session_data IS NOT NULL AND session_expires_at<=?
        AND status NOT IN ('Completed', 'Cancelled')
    `).bind(now),
    env.DB.prepare(`
      UPDATE upload_batches SET status='Failed'
      WHERE status='Uploading'
        AND NOT EXISTS (
          SELECT 1 FROM upload_jobs
          WHERE upload_jobs.batch_id=upload_batches.id
            AND upload_jobs.user_id=upload_batches.user_id
            AND upload_jobs.status IN ('Preparing', 'Uploading', 'Verifying')
        )
        AND EXISTS (
          SELECT 1 FROM upload_jobs
          WHERE upload_jobs.batch_id=upload_batches.id
            AND upload_jobs.user_id=upload_batches.user_id
            AND upload_jobs.status='Failed'
        )
    `),
    env.DB.prepare('DELETE FROM sessions WHERE expires_at<=?').bind(now),
    env.DB.prepare('DELETE FROM google_auth_states WHERE expires_at<=?').bind(now),
    env.DB.prepare('DELETE FROM oauth_states WHERE expires_at<=?').bind(now),
    env.DB.prepare('DELETE FROM email_verification_tokens WHERE expires_at<=?').bind(now),
    env.DB.prepare('DELETE FROM password_reset_tokens WHERE expires_at<=?').bind(now),
    env.DB.prepare('DELETE FROM password_recovery_codes WHERE expires_at<=? OR used_at IS NOT NULL').bind(now),
    env.DB.prepare('DELETE FROM auth_rate_limits WHERE window_start<?').bind(now - 24 * 60 * 60 * 1000),
  ])
}
