import { env } from '../config/env.js'

export function createVerificationWorkerEndpointClient(endpoint, {
  workerUrl = env.verificationWorkerUrl,
  fetchImpl = fetch,
  timeoutMs = env.verificationWorkerTimeoutMs,
  maxResponseBytes = env.maxWorkerResponseBytes,
} = {}) {
  return async function requestWorker(input) {
    let response
    try {
      response = await fetchImpl(`${workerUrl.replace(/\/+$/, '')}/${endpoint}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify(input),
        signal: AbortSignal.timeout(timeoutMs),
      })
    } catch {
      const error = new Error('The package verification worker is unavailable or timed out.')
      error.status = 503
      throw error
    }

    const contentLength = Number(response.headers.get('content-length'))
    if (Number.isFinite(contentLength) && contentLength > maxResponseBytes) {
      const error = new Error('The verification worker response exceeded the configured size limit.')
      error.status = 502
      throw error
    }

    let report
    try {
      const text = await response.text()
      if (Buffer.byteLength(text) > maxResponseBytes) {
        throw new Error('Response exceeded the configured size limit.')
      }
      report = JSON.parse(text)
    } catch {
      const error = new Error('The verification worker returned an invalid response.')
      error.status = 502
      throw error
    }

    if (!response.ok) {
      const error = new Error(report.error ?? 'The verification worker rejected the request.')
      error.status = response.status
      if (Array.isArray(report.details)) error.details = report.details
      throw error
    }

    if (!report || typeof report !== 'object' || Array.isArray(report)) {
      const error = new Error('The verification worker returned an invalid response.')
      error.status = 502
      throw error
    }
    return report
  }
}

export function createVerificationWorkerClient(options) {
  const requestWorker = createVerificationWorkerEndpointClient('verify', options)
  return async function verifyPackage(input) {
    const report = await requestWorker(input)
    if (!['ALLOW', 'BLOCK', 'NEEDS_REVIEW'].includes(report.verdict) ||
        typeof report.package !== 'string' || !report.checks) {
      const error = new Error('The verification worker returned an invalid report.')
      error.status = 502
      throw error
    }
    return report
  }
}

export const verifyPackage = createVerificationWorkerClient()
export const inspectPackage = createVerificationWorkerEndpointClient('inspect')
export const analyzeDependencyTree = createVerificationWorkerEndpointClient('dependency-tree', {
  timeoutMs: 180_000,
  maxResponseBytes: 8 * 1024 * 1024,
})
export const checkDependencyPolicy = createVerificationWorkerEndpointClient('policy-check', {
  timeoutMs: 15 * 60 * 1000,
  maxResponseBytes: 8 * 1024 * 1024,
})
