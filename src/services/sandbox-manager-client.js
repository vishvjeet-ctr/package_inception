import { env } from '../config/env.js'
import { verifyPackage } from './verification-worker-client.js'
import { combineSandboxEvidence } from './sandbox-policy.js'

const terminalStatuses = new Set(['COMPLETED', 'FAILED', 'CANCELLED', 'TIMED_OUT'])
const jobIdPattern = /^[0-9a-f]{32}$/i

function compactVulnerability(vulnerability, level) {
  const bounded = (value, limit) => typeof value === 'string' ? value.slice(0, limit) : null
  const result = {
    id: bounded(vulnerability?.id, 256) ?? 'UNKNOWN_ADVISORY_ID',
  }
  if (level === 2) return result
  if (level === 0) {
    result.aliases = Array.isArray(vulnerability?.aliases)
      ? vulnerability.aliases.slice(0, 5).map((alias) => bounded(alias, 128)).filter(Boolean)
      : []
    result.summary = bounded(vulnerability?.summary, 512)
    result.severity = bounded(vulnerability?.severity, 64)
  } else {
    result.summary = bounded(vulnerability?.summary, 128)
  }
  result.affectedRanges = Array.isArray(vulnerability?.affectedRanges)
    ? vulnerability.affectedRanges.slice(0, level === 0 ? 5 : 3).map((range) => ({
      type: bounded(range?.type, 64),
      events: Array.isArray(range?.events)
        ? range.events.slice(0, level === 0 ? 10 : 5).map((event) => ({
          introduced: bounded(event?.introduced, 128),
          fixed: bounded(event?.fixed, 128),
          last_affected: bounded(event?.last_affected, 128),
          limit: bounded(event?.limit, 128),
        }))
        : [],
    }))
    : []
  result.fixedVersions = Array.isArray(vulnerability?.fixedVersions)
    ? vulnerability.fixedVersions.slice(0, level === 0 ? 20 : 5).map((version) => bounded(version, 128)).filter(Boolean)
    : []
  return result
}

export function createSandboxVerificationEvidence(report, input, resolvedVersion) {
  const sourceVulnerabilities = Array.isArray(report.vulnerabilities) ? report.vulnerabilities : []
  let level = 0
  let vulnerabilities = sourceVulnerabilities.map((vulnerability) =>
    compactVulnerability(vulnerability, level))
  const evidence = {
    package: report.package ?? input.packageName,
    version: resolvedVersion,
    ecosystem: report.ecosystem ?? input.ecosystem,
    verdict: report.verdict,
    advisoryStatus: report.advisoryStatus,
    checks: report.checks?.osv ? { osv: report.checks.osv } : {},
    vulnerabilities,
    reportedVulnerabilityCount: sourceVulnerabilities.length,
    vulnerabilitiesTruncated: false,
  }
  const fits = () => Buffer.byteLength(JSON.stringify(evidence), 'utf8') <= 10 * 1024
  if (!fits()) {
    level = 1
    vulnerabilities = sourceVulnerabilities.map((vulnerability) =>
      compactVulnerability(vulnerability, level))
    evidence.vulnerabilities = vulnerabilities
  }
  if (!fits()) {
    level = 2
    vulnerabilities = sourceVulnerabilities.map((vulnerability) =>
      compactVulnerability(vulnerability, level))
    evidence.vulnerabilities = vulnerabilities
  }
  while (!fits() && evidence.vulnerabilities.length > 1) {
    evidence.vulnerabilities = evidence.vulnerabilities.slice(0, Math.ceil(evidence.vulnerabilities.length / 2))
    evidence.vulnerabilitiesTruncated = true
  }
  if (!fits()) throw new Error('The verification report exceeds the sandbox evidence size limit.')
  return evidence
}

function sleepWithSignal(duration, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error('Sandbox wait was cancelled.'))
      return
    }
    const cleanup = () => signal?.removeEventListener('abort', onAbort)
    const timer = setTimeout(() => {
      cleanup()
      resolve()
    }, duration)
    const onAbort = () => {
      clearTimeout(timer)
      cleanup()
      reject(signal.reason ?? new Error('Sandbox wait was cancelled.'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export function createSandboxManagerClient({
  managerUrl = env.sandboxManagerUrl,
  token = env.sandboxManagerToken,
  fetchImpl = fetch,
  timeoutMs = env.sandboxManagerTimeoutMs,
} = {}) {
  if (typeof managerUrl !== 'string' || !managerUrl) {
    throw new Error('SANDBOX_MANAGER_URL must be configured.')
  }

  async function request(path, { method = 'GET', body, signal } = {}) {
    if (typeof token !== 'string' || !token) {
      const error = new Error('SANDBOX_MANAGER_TOKEN is not configured.')
      error.status = 503
      throw error
    }
    let response
    try {
      response = await fetchImpl(`${managerUrl.replace(/\/+$/, '')}${path}`, {
        method,
        headers: {
          accept: 'application/json',
          authorization: `Bearer ${token}`,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        signal: signal
          ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
          : AbortSignal.timeout(timeoutMs),
      })
    } catch {
      const error = new Error('The sandbox manager is unavailable or timed out.')
      error.status = 503
      throw error
    }

    let result
    try {
      result = await response.json()
    } catch {
      const error = new Error('The sandbox manager returned an invalid response.')
      error.status = 502
      throw error
    }
    if (!response.ok) {
      const error = new Error(result.error ?? 'The sandbox manager rejected the request.')
      error.status = response.status
      throw error
    }
    return result
  }

  return {
    async health() {
      try {
        const response = await fetchImpl(`${managerUrl.replace(/\/+$/, '')}/health`, {
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(Math.min(timeoutMs, 3_000)),
        })
        if (!response.ok) {
          return {
            status: 'unavailable',
            message: `Sandbox manager health check returned HTTP ${response.status}.`,
          }
        }
        const result = await response.json()
        return result?.status === 'ok'
          ? { status: 'available' }
          : { status: 'unavailable', message: 'Sandbox manager health check returned an unexpected status.' }
      } catch {
        return { status: 'unavailable', message: 'Sandbox manager is unavailable or timed out.' }
      }
    },
    listJobs() {
      return request('/jobs')
    },
    createJob(input, options) {
      return request('/jobs', { method: 'POST', body: input, ...options })
    },
    getJob(jobId, options) {
      if (!jobIdPattern.test(jobId)) throw new TypeError('Invalid sandbox job ID.')
      return request(`/jobs/${encodeURIComponent(jobId)}`, options)
    },
    getReport(jobId, options) {
      if (!jobIdPattern.test(jobId)) throw new TypeError('Invalid sandbox job ID.')
      return request(`/jobs/${encodeURIComponent(jobId)}/report`, options)
    },
    cancelJob(jobId, options) {
      if (!jobIdPattern.test(jobId)) throw new TypeError('Invalid sandbox job ID.')
      return request(`/jobs/${encodeURIComponent(jobId)}/cancel`, {
        method: 'POST',
        body: {},
        ...options,
      })
    },
  }
}

export async function waitForSandboxJob(client, submitted, {
  signal,
  pollIntervalMs = 500,
  maxWaitMs = 150_000,
  sleep = sleepWithSignal,
} = {}) {
  if (!submitted || !jobIdPattern.test(submitted.jobId ?? '')) {
    throw new TypeError('The sandbox manager did not return a valid job ID.')
  }
  const deadline = Date.now() + maxWaitMs
  let job = submitted
  while (!terminalStatuses.has(job.status) && Date.now() < deadline) {
    await sleep(Math.min(pollIntervalMs, deadline - Date.now()), signal)
    job = await client.getJob(submitted.jobId, { signal })
  }
  if (!terminalStatuses.has(job.status)) {
    let cancellationWarning
    try {
      await client.cancelJob(submitted.jobId, { signal })
    } catch (error) {
      cancellationWarning = error.message
    }
    return {
      ...job,
      status: 'TIMED_OUT',
      warning: cancellationWarning
        ? `The sandbox job exceeded the MCP wait deadline, and cancellation failed: ${cancellationWarning}`
        : 'The sandbox job did not finish before the MCP wait deadline.',
    }
  }
  if (!job.report && job.status !== 'CANCELLED') {
    job.report = await client.getReport(submitted.jobId, { signal })
  }
  return job
}

export async function investigateSandbox(input, {
  verifier = verifyPackage,
  managerClient = createSandboxManagerClient(),
  signal,
} = {}) {
  const originalReport = await verifier({
    packageName: input.packageName,
    version: input.version,
    ecosystem: input.ecosystem,
  })
  const resolvedVersion = originalReport.versionInfo?.resolved ?? originalReport.version
  if (resolvedVersion !== input.version) {
    throw new Error('The verification worker did not confirm the requested exact package version.')
  }
  const { testProfile, ...request } = input
  const submitted = await managerClient.createJob({
    ...request,
    profile: testProfile,
    verificationReport: createSandboxVerificationEvidence(originalReport, input, resolvedVersion),
  }, { signal })
  const job = await waitForSandboxJob(managerClient, submitted, { signal })
  const sandboxReport = job.report ?? {
    status: job.status,
    jobId: job.jobId,
    suspiciousBehaviourObserved: null,
    affectedPathReached: null,
    observationStatus: 'NOT_AVAILABLE',
    warning: job.warning,
  }
  const combined = combineSandboxEvidence(originalReport, sandboxReport)
  return {
    ...combined,
    jobId: job.jobId,
    jobStatus: job.status,
    report: sandboxReport,
  }
}

export { terminalStatuses as sandboxTerminalStatuses }
