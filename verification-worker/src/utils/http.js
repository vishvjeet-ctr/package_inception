import { env } from '../config/env.js'

export class HttpServiceError extends Error {
  constructor(message, status) {
    super(message)
    this.name = 'HttpServiceError'
    this.status = status
  }
}

export async function fetchJson(fetchImpl, url, options = {}) {
  const response = await fetchImpl(url, {
    ...options,
    signal: options.signal
      ? AbortSignal.any([
          options.signal,
          AbortSignal.timeout(options.timeoutMs ?? env.registryTimeoutMs),
        ])
      : AbortSignal.timeout(options.timeoutMs ?? env.registryTimeoutMs),
    headers: {
      accept: 'application/json',
      'user-agent': 'slopsquat-shield/1.0',
      ...options.headers,
    },
  })

  if (!response.ok) {
    throw new HttpServiceError(`Service returned HTTP ${response.status}.`, response.status)
  }

  const contentLength = Number(response.headers.get('content-length'))
  if (Number.isFinite(contentLength) && contentLength > env.maxResponseBytes) {
    throw new HttpServiceError('Service response exceeded the configured size limit.')
  }

  let text
  if (response.body) {
    const chunks = []
    let totalBytes = 0
    for await (const chunk of response.body) {
      const buffer = Buffer.from(chunk)
      totalBytes += buffer.byteLength
      if (totalBytes > env.maxResponseBytes) {
        await response.body.cancel().catch(() => {})
        throw new HttpServiceError('Service response exceeded the configured size limit.')
      }
      chunks.push(buffer)
    }
    text = Buffer.concat(chunks).toString('utf8')
  } else {
    text = await response.text()
    if (Buffer.byteLength(text) > env.maxResponseBytes) {
      throw new HttpServiceError('Service response exceeded the configured size limit.')
    }
  }

  try {
    return JSON.parse(text)
  } catch {
    throw new HttpServiceError('Service returned invalid JSON.')
  }
}
