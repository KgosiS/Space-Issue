import { withApiSecurityHeaders } from '../../cloudflare/security-headers.js'

function errorResponse(status, error) {
  return Response.json(
    { status: 'error', error },
    {
      status,
      headers: { 'cache-control': 'no-store' },
    },
  )
}

export async function onRequest({ request, env }) {
  if (typeof env?.API?.fetch !== 'function') {
    return withApiSecurityHeaders(errorResponse(503, 'API service is not configured'), request)
  }

  try {
    const response = await env.API.fetch(request)
    return withApiSecurityHeaders(response, request)
  } catch {
    console.error('API Service Binding request failed')
    return withApiSecurityHeaders(errorResponse(502, 'API service is unavailable'), request)
  }
}
