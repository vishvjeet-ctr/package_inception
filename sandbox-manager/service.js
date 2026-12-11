import { randomBytes } from 'node:crypto'
import { validateJobInput, validateManagerToken, constantTimeTokenMatch, readManagerConfig } from './policy.js'
import { FixedRegistryClient, inspectTarGzip } from './registry.js'
import { DockerEngine, isImmutableImageReference } from './docker-engine.js'

function baseReport(input, extra = {}) {
  const verificationReport = input.verificationReport || null
  const vulnerabilities = verificationReport?.vulnerabilities || []
  const confirmedVulnerability = input.advisoryStatus === 'CONFIRMED_AFFECTED' ||
    verificationReport?.advisoryStatus === 'CONFIRMED_AFFECTED' ||
    vulnerabilities.length > 0
  const advisoryStatus = confirmedVulnerability
    ? 'CONFIRMED_AFFECTED'
    : verificationReport?.advisoryStatus ||
      (verificationReport?.checks?.osv === 'PASSED' ? 'NO_KNOWN_MATCH' :
        input.advisoryStatus === 'NOT_CONFIRMED' ? 'NO_KNOWN_MATCH' :
          input.advisoryStatus || 'UNKNOWN')
  const report = {
    packageName: input.packageName,
    ecosystem: input.ecosystem,
    version: input.version,
    profile: input.profile,
    reason: input.reason,
    status: 'INCONCLUSIVE',
    verdict: 'NEEDS_REVIEW',
    advisoryStatus: input.advisoryStatus || 'UNKNOWN',
    advisories: input.advisories || [],
    observations: {},
    findings: [],
    warnings: [],
    limitations: [
      'Sandbox observations are incomplete and do not establish that a package is safe.',
      'The harness is not comprehensive behavior monitoring; unobserved behavior may still occur.',
    ],
    ...extra,
    verificationReport,
    verificationVerdict: verificationReport?.verdict || null,
    verificationAdvisoryStatus: verificationReport?.advisoryStatus || null,
    vulnerabilities,
    advisoryStatus,
    verdict: verificationReport?.verdict === 'BLOCK' ? 'BLOCK' : 'NEEDS_REVIEW',
  }
  return report
}

function unavailableReport(input, reason) {
  return baseReport(input, {
    status: 'NOT_AVAILABLE',
    warnings: [reason],
    limitations: [
      'The requested profile was not executed.',
      'Sandbox observations are incomplete and do not establish that a package is safe.',
    ],
  })
}

function errorReport(input, reason, status = 'INCONCLUSIVE') {
  return baseReport(input, {
    status,
    warnings: [reason.slice(0, 500)],
    observations: {
      execution: 'INCONCLUSIVE',
      comprehensiveMonitoring: 'NOT_AVAILABLE',
    },
  })
}

function profileIsSupported(input, { registry, engine, image }) {
  if (!['STATIC_INSPECTION', 'INSTALL_BEHAVIOUR', 'IMPORT_SMOKE_TEST'].includes(input.profile)) {
    return 'The requested allowlisted profile is not implemented by this fixed harness.'
  }
  if (!registry?.httpsProxy) return 'HTTPS_PROXY is not configured; package registry access was not attempted.'
  if (input.profile === 'STATIC_INSPECTION') return null
  if (input.ecosystem !== 'npm') return 'The fixed execution harness supports npm profiles only.'
  if (!engine) return 'Docker Engine access is not configured.'
  if (!isImmutableImageReference(image)) {
    return 'A preconfigured local immutable SANDBOX_IMAGE digest is required; the manager never pulls images.'
  }
  return null
}

export async function executeSandboxJob(input, context, dependencies) {
  const { registry, engine, image, config } = dependencies
  const unsupportedReason = profileIsSupported(input, { registry, engine, image })
  if (unsupportedReason) return unavailableReport(input, unsupportedReason)

  const artifact = await registry.fetchArtifact(input, { signal: context.signal })
  context.setArtifact(artifact.archive)
  const archiveEvidence = {
    registryMetadata: 'PASSED',
    artifactIntegrity: 'PASSED',
    artifactSha256: artifact.sha256,
    artifactHost: artifact.artifactHost,
  }
  if (input.profile === 'STATIC_INSPECTION') {
    const inspection = inspectTarGzip(artifact.archive, input.ecosystem)
    const manifestMismatch = input.ecosystem === 'npm' &&
      (inspection.manifest?.name !== input.packageName || inspection.manifest?.version !== input.version)
    const report = baseReport(input, {
      status: manifestMismatch || inspection.manifestError ? 'NEEDS_REVIEW' : inspection.status,
      observations: {
        artifact: archiveEvidence,
        staticInspection: inspection.status,
        sourceFilesScanned: inspection.scannedFiles,
        sourceFindingsTruncated: inspection.findingsTruncated,
        sourceOccurrencesTruncated: inspection.occurrencesTruncated,
        packageExecution: 'NOT_RUN',
        behaviorMonitoring: 'NOT_RUN',
      },
      findings: inspection.findings,
      warnings: [
        inspection.warning || inspection.reason,
        inspection.manifestError,
        manifestMismatch ? 'The npm archive manifest does not match the requested exact package identity.' : null,
      ].filter(Boolean),
    })
    return report
  }

  const preflight = inspectTarGzip(artifact.archive, 'npm')
  if (preflight.manifestError || preflight.manifest?.name !== input.packageName ||
      preflight.manifest?.version !== input.version) {
    return baseReport(input, {
      status: 'INCONCLUSIVE',
      observations: {
        artifact: archiveEvidence,
        packageExecution: 'NOT_RUN',
        preflight: 'FAILED',
      },
      findings: preflight.findings,
      warnings: [
        preflight.manifestError || 'The npm archive manifest did not match the requested exact package identity; execution was not attempted.',
      ],
    })
  }

  const timeoutSeconds = Math.ceil(config.jobTimeoutMs / 1000)
  const containerId = await engine.createContainer({
    image,
    jobId: context.jobId,
    packageName: input.packageName,
    profile: input.profile,
    timeoutSeconds,
  }, context.signal)
  context.setContainerId(containerId)
  await engine.startContainer(containerId, context.signal)
  const waitPromise = engine.waitContainer(containerId, context.signal)
  waitPromise.catch(() => {})
  const captured = await engine.attachInputAndCollect(containerId, artifact.archive, context.signal)
  const state = await waitPromise
  const exitCode = Number.isInteger(state?.StatusCode) ? state.StatusCode : null
  const output = captured.output.slice(0, 6000)
  const result = exitCode === 0 ? 'PASSED' : exitCode === null ? 'INCONCLUSIVE' : 'FAILED'
  return baseReport(input, {
    status: 'INCONCLUSIVE',
    observations: {
      artifact: archiveEvidence,
      profileResult: result,
      exitCode,
      output,
      outputTruncated: captured.truncated,
      timedObservationWindowSeconds: timeoutSeconds,
      networkAccess: 'BLOCKED',
      filesystem: 'READ_ONLY_ROOT_WITH_BOUNDED_TMPFS',
      comprehensiveMonitoring: 'NOT_AVAILABLE',
      behaviorMonitoring: {
        lifecycleActivity: input.profile === 'INSTALL_BEHAVIOUR' ? 'NOT_AVAILABLE' : 'NOT_RUN',
        importTimeActivity: input.profile === 'IMPORT_SMOKE_TEST' ? 'NOT_AVAILABLE' : 'NOT_RUN',
        unexpectedChildProcesses: 'NOT_AVAILABLE',
        filesystemAccess: 'NOT_AVAILABLE',
        networkAttempts: 'NOT_AVAILABLE',
        syntheticCanaryAccess: 'NOT_RUN',
        crashAndExceptionTracing: 'NOT_AVAILABLE',
      },
    },
    warnings: [
      exitCode === 0
        ? 'The fixed harness completed without a reported error; this limited result is not a safety verdict.'
        : exitCode === null
          ? 'The harness did not return a readable exit marker.'
          : `The fixed harness exited with code ${exitCode}.`,
    ],
  })
}

export class SandboxManager {
  constructor({
    config = readManagerConfig(),
    engine = null,
    registry = new FixedRegistryClient({ httpsProxy: config.httpsProxy }),
    image = config.image,
    executor,
  } = {}) {
    this.config = config
    this.engine = engine
    this.registry = registry
    this.image = image
    this.executor = executor || ((input, context) =>
      executeSandboxJob(input, context, { registry: this.registry, engine: this.engine, image: this.image, config: this.config }))
    this.jobs = new Map()
    this.queue = []
    this.active = new Set()
    this.closed = false
  }

  async initialize() {
    if (this.engine) await this.engine.cleanupManagedContainers()
  }

  submit(input) {
    if (this.closed) {
      const error = new Error('Sandbox manager is shutting down.')
      error.code = 'UNAVAILABLE'
      throw error
    }
    const errors = validateJobInput(input)
    if (errors.length) {
      const error = new TypeError(errors.join(' '))
      error.code = 'INVALID_INPUT'
      error.details = errors
      throw error
    }
    if (this.queue.length >= this.config.maxQueue) {
      const error = new Error('The bounded sandbox queue is full.')
      error.code = 'QUEUE_FULL'
      throw error
    }
    this.pruneJobs()
    if (this.jobs.size >= this.config.maxJobs) {
      const error = new Error('The bounded job history is full.')
      error.code = 'QUEUE_FULL'
      throw error
    }
    const now = new Date().toISOString()
    const job = {
      jobId: randomBytes(16).toString('hex'),
      input: structuredClone(input),
      status: 'QUEUED',
      createdAt: now,
      updatedAt: now,
      report: null,
      containerId: null,
      artifact: null,
      controller: new AbortController(),
      timedOut: false,
      timeoutHandle: null,
    }
    this.jobs.set(job.jobId, job)
    this.queue.push(job)
    this.dispatch()
    return { jobId: job.jobId, status: job.status, createdAt: job.createdAt }
  }

  get(jobId) {
    const job = this.jobs.get(jobId)
    if (!job) return null
    return {
      jobId: job.jobId,
      status: job.status,
      createdAt: job.createdAt,
      updatedAt: job.updatedAt,
      packageName: job.input.packageName,
      ecosystem: job.input.ecosystem,
      version: job.input.version,
      profile: job.input.profile,
      reportAvailable: Boolean(job.report),
    }
  }

  list({ limit = 100, offset = 0 } = {}) {
    const jobs = [...this.jobs.values()]
      .sort((left, right) => right.createdAt.localeCompare(left.createdAt))
      .slice(offset, offset + limit)
      .map((job) => this.get(job.jobId))
    return { jobs, total: this.jobs.size }
  }

  getReport(jobId) {
    return this.jobs.get(jobId)?.report || null
  }

  async cancel(jobId) {
    const job = this.jobs.get(jobId)
    if (!job) return null
    if (['COMPLETED', 'FAILED', 'CANCELLED', 'TIMED_OUT'].includes(job.status)) {
      return { jobId, status: job.status, cancelled: false }
    }
    const queuedIndex = this.queue.indexOf(job)
    if (queuedIndex >= 0) this.queue.splice(queuedIndex, 1)
    job.status = 'CANCELLED'
    job.updatedAt = new Date().toISOString()
    job.report = errorReport(job.input, 'The job was cancelled before a complete observation was produced.')
    job.controller.abort(new Error('Job cancelled.'))
    job.artifact = null
    await this.cleanupContainer(job, 'cancellation')
    this.dispatch()
    return { jobId, status: job.status, cancelled: true }
  }

  async close() {
    this.closed = true
    for (const job of [...this.queue]) await this.cancel(job.jobId)
    for (const jobId of [...this.active]) await this.cancel(jobId)
  }

  async cleanupContainer(job, phase) {
    if (!job.containerId || !this.engine) return
    const containerId = job.containerId
    try {
      await this.engine.removeContainer(containerId)
      if (job.containerId === containerId) job.containerId = null
    } catch (error) {
      const warning = `Disposable container cleanup failed during ${phase}: ${error.message || 'unknown error'}.`
      console.error(JSON.stringify({ jobId: job.jobId, event: 'container_cleanup_failed', phase, error: error.message }))
      if (job.report) {
        job.report.warnings = [...(job.report.warnings || []), warning]
        job.report.observations = { ...(job.report.observations || {}), cleanup: 'FAILED' }
      }
    }
  }

  dispatch() {
    if (this.closed) return
    while (this.active.size < this.config.concurrency && this.queue.length) {
      const job = this.queue.shift()
      if (job.status !== 'QUEUED') continue
      this.active.add(job.jobId)
      void this.run(job)
    }
  }

  async run(job) {
    job.status = 'RUNNING'
    job.updatedAt = new Date().toISOString()
    let abortHandler
    const aborted = new Promise((_, reject) => {
      job.controller.signal.addEventListener('abort', abortHandler = () => {
        reject(job.controller.signal.reason || new Error('Job aborted.'))
      }, { once: true })
    })
    job.timeoutHandle = setTimeout(() => {
      job.timedOut = true
      job.controller.abort(new Error('Job deadline exceeded.'))
      void this.cleanupContainer(job, 'timeout')
    }, this.config.jobTimeoutMs)
    const execution = Promise.resolve().then(() => this.executor(job.input, {
      jobId: job.jobId,
      signal: job.controller.signal,
      setArtifact: (artifact) => { job.artifact = artifact },
      setContainerId: (containerId) => {
        job.containerId = containerId
        if (job.controller.signal.aborted) void this.cleanupContainer(job, 'aborted-before-container-start')
      },
    }))
    try {
      const report = await Promise.race([execution, aborted])
      if (job.status === 'RUNNING') {
        job.report = report
        job.status = 'COMPLETED'
      }
    } catch (error) {
      if (job.status === 'CANCELLED') {
        // Cancellation already assigned the terminal report.
      } else if (job.timedOut) {
        job.status = 'TIMED_OUT'
        job.report = errorReport(job.input, 'The sandbox job exceeded its configured deadline.')
      } else {
        job.status = 'FAILED'
        job.report = errorReport(job.input, `The sandbox job could not complete: ${error.message || 'unknown error'}`)
      }
    } finally {
      clearTimeout(job.timeoutHandle)
      job.updatedAt = new Date().toISOString()
      job.artifact = null
      await this.cleanupContainer(job, 'job-completion')
      this.active.delete(job.jobId)
      this.pruneJobs()
      this.dispatch()
      job.controller.signal.removeEventListener('abort', abortHandler)
    }
  }

  pruneJobs() {
    if (this.jobs.size < this.config.maxJobs) return
    for (const [jobId, job] of this.jobs) {
      if (!['QUEUED', 'RUNNING'].includes(job.status)) this.jobs.delete(jobId)
      if (this.jobs.size < this.config.maxJobs) break
    }
  }
}

function send(response, status, value) {
  const body = Buffer.from(JSON.stringify(value))
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  })
  response.end(body)
}

function tokenFromRequest(request, expected) {
  const authorization = request.headers.authorization
  const bearer = typeof authorization === 'string'
    ? authorization.match(/^Bearer ([A-Za-z0-9._~-]+)$/)?.[1]
    : null
  const header = request.headers['x-sandbox-manager-token']
  const tokens = [bearer, typeof header === 'string' ? header : null].filter(Boolean)
  return tokens.length > 0 && tokens.every((token) => constantTimeTokenMatch(expected, token))
}

async function readJsonBody(request) {
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers['content-type'] || '')) {
    const error = new Error('Content-Type must be application/json.')
    error.status = 415
    throw error
  }
  const chunks = []
  let length = 0
  for await (const chunk of request) {
    length += chunk.length
    if (length > 16 * 1024) {
      const error = new Error('Request body exceeds the 16 KB limit.')
      error.status = 413
      throw error
    }
    chunks.push(chunk)
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    const error = new Error('Request body must be valid JSON.')
    error.status = 400
    throw error
  }
}

export function createService({ manager, token = process.env.SANDBOX_MANAGER_TOKEN } = {}) {
  if (!manager) throw new TypeError('A SandboxManager instance is required.')
  const expectedToken = validateManagerToken(token)
  return async function handle(request, response) {
    request.setTimeout(15000, () => request.destroy())
    if (request.method === 'GET' && request.url === '/health') {
      send(response, 200, { status: 'ok' })
      return
    }
    if (!tokenFromRequest(request, expectedToken)) {
      send(response, 401, { error: 'unauthorized' })
      return
    }
    const url = new URL(request.url, 'http://sandbox-manager.internal')
    try {
      if (request.method === 'GET' && url.pathname === '/jobs') {
        const jobs = manager.list()
        send(response, 200, jobs)
        return
      }
      if (request.method === 'POST' && url.pathname === '/jobs') {
        const body = await readJsonBody(request)
        const accepted = manager.submit(body)
        send(response, 202, accepted)
        return
      }
      const match = url.pathname.match(/^\/jobs\/([a-f0-9]{32})(?:\/(report|cancel))?$/)
      if (!match) {
        send(response, 404, { error: 'not_found' })
        return
      }
      const [, jobId, action] = match
      if (!action && request.method === 'GET') {
        const job = manager.get(jobId)
        send(response, job ? 200 : 404, job || { error: 'not_found' })
        return
      }
      if (action === 'report' && request.method === 'GET') {
        const report = manager.getReport(jobId)
        if (report) {
          send(response, 200, report)
          return
        }
        send(response, manager.get(jobId) ? 409 : 404, {
          error: manager.get(jobId) ? 'report_not_ready' : 'not_found',
        })
        return
      }
      if (action === 'cancel' && request.method === 'POST') {
        const result = await manager.cancel(jobId)
        send(response, result ? 202 : 404, result || { error: 'not_found' })
        return
      }
      send(response, 405, { error: 'method_not_allowed' })
    } catch (error) {
      const status = error.status || (error.code === 'INVALID_INPUT' ? 400 :
        error.code === 'QUEUE_FULL' ? 503 : error.code === 'UNAVAILABLE' ? 503 : 500)
      send(response, status, {
        error: status === 400 ? 'invalid_request' :
          status === 415 ? 'unsupported_media_type' :
            status === 413 ? 'request_too_large' :
              status === 503 ? 'manager_unavailable' : 'internal_error',
        ...(status === 400 && error.details ? { details: error.details } : {}),
      })
    }
  }
}

export function createManagerFromEnvironment(env = process.env) {
  const token = validateManagerToken(env.SANDBOX_MANAGER_TOKEN)
  const config = readManagerConfig(env)
  const engine = new DockerEngine({ socketPath: config.dockerSocket })
  const registry = new FixedRegistryClient({ httpsProxy: config.httpsProxy })
  const manager = new SandboxManager({ config, engine, registry, image: config.image })
  return { manager, token, config }
}
