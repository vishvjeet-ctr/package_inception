import { timingSafeEqual } from 'node:crypto'

export const PROFILES = Object.freeze([
  'STATIC_INSPECTION',
  'INSTALL_BEHAVIOUR',
  'IMPORT_SMOKE_TEST',
])
export const REASONS = Object.freeze([
  'SUSPICIOUS_INSTALL_SCRIPT',
  'SUSPICIOUS_SOURCE_CODE',
  'CONFLICTING_EVIDENCE',
  'INSTALL_TIME_BEHAVIOUR',
  'ADVISORY_REACHABILITY',
  'EXPLICIT_ANALYST_REQUEST',
  'EXPLICIT_CODING_AGENT_REQUEST',
  'INCOMPLETE_EVIDENCE',
])
const ALLOWED_PROFILES = new Set([
  ...PROFILES,
  'ADVISORY_REACHABILITY',
  'COMPATIBILITY_TEST',
])

const npmName = /^(?:@[a-z0-9][a-z0-9._~-]{0,213}\/)?[a-z0-9][a-z0-9._~-]{0,213}$/
const pypiName = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,213})$/
const npmVersion = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/
const pypiVersion = /^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]*)?(?:\.post[0-9]*)?(?:\.dev[0-9]*)?(?:\+[a-z0-9]+(?:[.-][a-z0-9]+)*)?$/i
const advisoryId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/
const allowedFields = new Set([
  'packageName',
  'ecosystem',
  'version',
  'reason',
  'profile',
  'advisoryStatus',
  'advisories',
  'verificationReport',
])

function validateVerificationReport(report, input) {
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    return 'verificationReport must be a bounded object.'
  }
  let nodeCount = 0
  function visit(value, depth) {
    nodeCount += 1
    if (nodeCount > 2000 || depth > 8) return false
    if (value === null || typeof value === 'boolean') return true
    if (typeof value === 'number') return Number.isFinite(value)
    if (typeof value === 'string') return value.length <= 4096
    if (Array.isArray(value)) {
      return value.length <= 100 && value.every((item) => visit(item, depth + 1))
    }
    if (typeof value !== 'object') return false
    const keys = Object.keys(value)
    return keys.length <= 100 && keys.every((key) =>
      key.length <= 128 && visit(value[key], depth + 1))
  }
  if (!visit(report, 0)) return 'verificationReport exceeds structural limits.'
  let serialized
  try {
    serialized = JSON.stringify(report)
  } catch {
    return 'verificationReport must contain JSON-compatible data.'
  }
  if (Buffer.byteLength(serialized, 'utf8') > 12 * 1024) {
    return 'verificationReport exceeds the 12 KB limit.'
  }

  const packageName = report.packageName ?? report.package
  if (packageName !== input.packageName ||
      (report.packageName !== undefined && report.packageName !== input.packageName) ||
      (report.package !== undefined && report.package !== input.packageName) ||
      report.ecosystem !== input.ecosystem || report.version !== input.version) {
    return 'verificationReport package, ecosystem, and exact version must match the job.'
  }
  if (report.verdict !== undefined && !['ALLOW', 'NEEDS_REVIEW', 'BLOCK'].includes(report.verdict)) {
    return 'verificationReport verdict is not supported.'
  }
  if (report.advisoryStatus !== undefined &&
      (typeof report.advisoryStatus !== 'string' || report.advisoryStatus.length > 64)) {
    return 'verificationReport advisoryStatus must be a bounded string.'
  }
  if (report.vulnerabilities !== undefined &&
      (!Array.isArray(report.vulnerabilities) || report.vulnerabilities.length > 100)) {
    return 'verificationReport vulnerabilities must be an array of at most 100 entries.'
  }
  return null
}

export function validateJobInput(value) {
  const errors = []
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return ['A JSON object is required.']
  }
  for (const key of Object.keys(value)) {
    if (!allowedFields.has(key)) errors.push(`Unexpected field: ${key}.`)
  }

  if (value.ecosystem !== 'npm' && value.ecosystem !== 'pypi') {
    errors.push('ecosystem must be exactly "npm" or "pypi".')
  }
  if (typeof value.packageName !== 'string' ||
      !(value.ecosystem === 'npm' ? npmName : pypiName).test(value.packageName) ||
      (value.ecosystem === 'npm' && value.packageName.includes('..'))) {
    errors.push('packageName is not a valid name for the selected ecosystem.')
  }
  if (typeof value.version !== 'string' ||
      !(value.ecosystem === 'npm' ? npmVersion : pypiVersion).test(value.version)) {
    errors.push('version must be an exact version, not a range or tag.')
  }
  if (!REASONS.includes(value.reason)) errors.push('reason is not supported.')
  if (!ALLOWED_PROFILES.has(value.profile)) errors.push('profile is not supported.')
  if (value.advisoryStatus !== undefined &&
      !['CONFIRMED_AFFECTED', 'NOT_CONFIRMED', 'UNKNOWN'].includes(value.advisoryStatus)) {
    errors.push('advisoryStatus is not supported.')
  }
  if (value.advisories !== undefined &&
      (!Array.isArray(value.advisories) || value.advisories.length > 100 ||
       value.advisories.some((id) => typeof id !== 'string' || !advisoryId.test(id)))) {
    errors.push('advisories must be an array of at most 100 bounded identifier strings.')
  }
  if (value.verificationReport !== undefined) {
    const reportError = validateVerificationReport(value.verificationReport, value)
    if (reportError) errors.push(reportError)
  }
  return errors
}

export function constantTimeTokenMatch(expected, actual) {
  if (typeof expected !== 'string' || typeof actual !== 'string') return false
  const expectedBuffer = Buffer.from(expected)
  const actualBuffer = Buffer.from(actual)
  return expectedBuffer.length === actualBuffer.length &&
    timingSafeEqual(expectedBuffer, actualBuffer)
}

export function validateManagerToken(token) {
  if (typeof token !== 'string' || token.length < 32 || token.length > 256 ||
      !/^[A-Za-z0-9._~-]+$/.test(token)) {
    throw new TypeError('SANDBOX_MANAGER_TOKEN must be 32-256 URL-safe characters.')
  }
  return token
}

export function readManagerConfig(env = process.env) {
  const numberSetting = (name, fallback, min, max) => {
    const raw = env[name]
    if (raw === undefined || raw === '') return fallback
    const value = Number(raw)
    if (!Number.isInteger(value) || value < min || value > max) {
      throw new TypeError(`${name} must be an integer from ${min} to ${max}.`)
    }
    return value
  }
  return Object.freeze({
    port: numberSetting('PORT', 7003, 1, 65535),
    concurrency: numberSetting('SANDBOX_MANAGER_CONCURRENCY', 2, 1, 4),
    maxQueue: numberSetting('SANDBOX_MANAGER_MAX_QUEUE', 12, 1, 50),
    jobTimeoutMs: numberSetting('SANDBOX_MANAGER_JOB_TIMEOUT_MS', 120000, 1000, 300000),
    maxJobs: numberSetting('SANDBOX_MANAGER_MAX_JOBS', 500, 10, 2000),
    httpsProxy: env.HTTPS_PROXY || env.https_proxy || '',
    dockerSocket: env.DOCKER_SOCKET || '/var/run/docker.sock',
    image: env.SANDBOX_IMAGE || '',
  })
}
