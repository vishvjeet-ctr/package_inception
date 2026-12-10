import { env } from './config/env.js'
import { findSimilarPackages } from './utils/similarity.js'
import { MemoryCache } from './utils/cache.js'
import { getRegistryPackage, normalizePackageName } from './registry-service.js'
import { queryVulnerabilities } from './vulnerability-service.js'
import { verifyRepository } from './repository-service.js'
import { calculateVerdict } from './evidence-engine.js'
import { inspectStaticMetadata } from './static-inspector.js'

const inputEcosystems = ['npm', 'pypi']
const cache = new MemoryCache()

export function validatePackageInput(input) {
  const errors = []
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return ['Input must be an object.']
  }
  if (typeof input.packageName !== 'string' || input.packageName.trim().length === 0 || input.packageName.length > 214) {
    errors.push('packageName must be a non-empty string of at most 214 characters.')
  }
  if (typeof input.ecosystem !== 'string' || !inputEcosystems.includes(input.ecosystem)) {
    errors.push('ecosystem must be either "npm" or "pypi".')
  }
  if (input.version !== undefined &&
      (typeof input.version !== 'string' || input.version.trim().length === 0 || input.version.length > 128)) {
    errors.push('version must be a non-empty string of at most 128 characters.')
  }

  if (errors.length === 0 && input.ecosystem === 'npm' &&
      (!/^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/.test(input.packageName) ||
       input.packageName.includes('..'))) {
    errors.push('packageName is not a valid npm package name.')
  }
  if (errors.length === 0 && input.ecosystem === 'pypi' &&
      !/^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(input.packageName)) {
    errors.push('packageName is not a valid PyPI project name.')
  }
  return errors
}

function emptyChecks(status = 'NOT_RUN') {
  return {
    registry: status,
    version: status,
    metadata: status,
    typosquatting: status,
    osv: status,
    repository: status,
    staticInspection: status,
  }
}

function metadataStatus(metadata, normalizedName) {
  if (typeof metadata.name !== 'string' ||
      typeof metadata.description !== 'string' ||
      !Array.isArray(metadata.maintainers) ||
      metadata.maintainers.length === 0 ||
      typeof metadata.license !== 'string' ||
      typeof metadata.repository !== 'string') {
    return 'NEEDS_REVIEW'
  }
  if (normalizePackageName(metadata.name, metadata.ecosystem) !== normalizedName) {
    return 'NEEDS_REVIEW'
  }
  return 'PASSED'
}

function packageAgeDays(metadata, now) {
  const dates = metadata.releaseDates
    .map(({ date }) => date)
    .filter(Boolean)
    .map((date) => Date.parse(date))
    .filter(Number.isFinite)
  if (!dates.length) return null
  return Math.floor((now - Math.min(...dates)) / 86_400_000)
}

function reportBase(packageName, version, ecosystem) {
  return {
    package: packageName,
    ecosystem,
    version,
    verdict: 'NEEDS_REVIEW',
    riskLevel: 'MEDIUM',
    checks: emptyChecks(),
    registry: { exists: null, status: 'NOT_CHECKED' },
    versionInfo: null,
    metadata: null,
    typosquatting: { matches: [] },
    vulnerabilities: [],
    staticInspection: { status: 'NOT_CHECKED', findings: [] },
    repository: { status: 'NOT_CHECKED', verified: false },
    evidence: [],
    warnings: [],
    limitations: [
      'This report uses registry metadata and advisory intelligence only; package code was not downloaded or executed.',
      'An ALLOW verdict is limited to the checks and data sources listed here and is not a guarantee of safety.',
    ],
    recommendation: 'Review the evidence and warnings before adopting this package version.',
  }
}

async function verifyUncached({ packageName, version, ecosystem, fetchImpl, now }) {
  const report = reportBase(packageName, version, ecosystem)
  let metadata

  try {
    metadata = await getRegistryPackage(packageName, ecosystem, fetchImpl)
  } catch {
    report.checks.registry = 'NEEDS_REVIEW'
    report.warnings.push('The official package registry could not be reached or returned invalid data.')
    report.evidence.push({ check: 'registry', detail: 'Registry verification did not complete.' })
    Object.assign(report, calculateVerdict(report))
    return report
  }

  if (!metadata) {
    report.registry = { exists: false, status: 'NOT_FOUND' }
    report.checks.registry = 'FAILED'
    report.checks.version = 'NOT_RUN'
    report.evidence.push({
      check: 'registry',
      source: ecosystem === 'npm'
        ? `https://registry.npmjs.org/${encodeURIComponent(packageName)}`
        : `https://pypi.org/pypi/${encodeURIComponent(packageName)}/json`,
      detail: 'The package was not found in the declared official registry.',
    })
    report.warnings.push('A registry 404 establishes package non-existence only; it does not explain why the name is absent.')
    report.checks.metadata = 'NOT_RUN'
    report.checks.typosquatting = 'NOT_RUN'
    report.checks.osv = 'NOT_RUN'
    report.checks.repository = 'NOT_RUN'
    Object.assign(report, calculateVerdict(report))
    return report
  }

  const normalizedName = normalizePackageName(packageName, ecosystem)
  metadata.ecosystem = ecosystem
  report.registry = { exists: true, status: 'FOUND', url: metadata.registryUrl }
  report.checks.registry = 'PASSED'
  report.evidence.push({ check: 'registry', source: metadata.registryUrl, detail: 'Package metadata was retrieved from the official registry.' })

  const requestedVersion = version === 'latest' ? metadata.latestVersion : version
  const versionExists = metadata.versions.includes(requestedVersion)
  const requestedVersionDate = metadata.releaseDates.find((entry) => entry.version === requestedVersion)?.date ?? null
  const latestVersionDate = metadata.releaseDates.find((entry) => entry.version === metadata.latestVersion)?.date ?? null
  report.versionInfo = {
    requested: version,
    resolved: requestedVersion,
    latest: metadata.latestVersion,
    exists: Boolean(versionExists),
    requestedVersionDate,
    latestVersionDate,
    differsFromLatest: Boolean(versionExists && requestedVersion !== metadata.latestVersion),
    deprecated: Boolean(metadata.deprecated || metadata.deprecatedVersions?.includes(requestedVersion)),
    publishedVersionCount: metadata.versionCount,
    packageAgeDays: packageAgeDays(metadata, now),
  }
  report.checks.version = versionExists ? 'PASSED' : 'NEEDS_REVIEW'
  if (!versionExists) {
    report.warnings.push(`Requested version "${version}" was not found in the registry metadata.`)
    report.evidence.push({ check: 'version', detail: 'The requested version is absent; the package itself exists.' })
  } else if (report.versionInfo.differsFromLatest) {
    report.warnings.push('The requested version is not the latest release. This alone is not evidence of maliciousness.')
  }
  if (report.versionInfo.deprecated) {
    report.checks.metadata = 'NEEDS_REVIEW'
    report.warnings.push('The package is marked deprecated by its registry metadata.')
  }

  report.metadata = {
    name: metadata.name,
    description: metadata.description,
    publisher: metadata.publisher,
    maintainers: metadata.maintainers,
    repository: metadata.repository,
    homepage: metadata.homepage,
    license: metadata.license,
    versionCount: metadata.versionCount,
    releaseDates: metadata.releaseDates,
  }
  report.staticInspection = inspectStaticMetadata(metadata, requestedVersion)
  if (report.staticInspection.findings.length > 0) {
    report.warnings.push('The selected npm version declares one or more lifecycle scripts; review them before installation.')
    report.evidence.push({
      check: 'staticInspection',
      detail: 'Lifecycle script declarations were inspected as metadata only; no package command was run.',
      findings: report.staticInspection.findings,
    })
  }
  report.checks.staticInspection = report.staticInspection.status
  const basicMetadataStatus = metadataStatus(metadata, normalizedName)
  if (report.checks.metadata !== 'NEEDS_REVIEW') report.checks.metadata = basicMetadataStatus
  if (basicMetadataStatus === 'NEEDS_REVIEW') {
    report.warnings.push('One or more descriptive or ownership metadata fields are missing or inconsistent.')
  }

  report.typosquatting.matches = findSimilarPackages(packageName, ecosystem)
  if (report.typosquatting.matches.length) {
    report.checks.typosquatting = 'NEEDS_REVIEW'
    report.evidence.push({
      check: 'typosquatting',
      detail: 'The package name resembles a popular package; similarity alone does not establish malicious intent.',
      matches: report.typosquatting.matches,
    })
    report.warnings.push('Review the package identity carefully; name similarity is a signal, not proof of maliciousness.')
  } else {
    report.checks.typosquatting = 'PASSED'
  }

  const ageDays = report.versionInfo.packageAgeDays
  if (ageDays === null || ageDays < 180 || metadata.versionCount < 5) {
    report.checks.metadata = 'NEEDS_REVIEW'
    report.warnings.push('The package does not meet the configured established-package thresholds (180 days and 5 releases), or release dates are incomplete.')
  }

  try {
    report.vulnerabilities = await queryVulnerabilities({
      packageName,
      version: requestedVersion,
      ecosystem,
      fetchImpl,
    })
    report.checks.osv = report.vulnerabilities.length ? 'NEEDS_REVIEW' : 'PASSED'
    if (report.vulnerabilities.length) {
      report.evidence.push({
        check: 'osv',
        source: 'https://osv.dev/',
        detail: `${report.vulnerabilities.length} applicable advisory record(s) were returned by OSV.`,
      })
      report.warnings.push('Applicable vulnerability advisories require review; an advisory-free result does not prove that the package is safe.')
    } else {
      report.evidence.push({ check: 'osv', source: 'https://osv.dev/', detail: 'No applicable advisory was returned for the requested version.' })
    }
  } catch {
    report.checks.osv = 'NEEDS_REVIEW'
    report.warnings.push('The OSV vulnerability service could not be reached or returned invalid data.')
    report.evidence.push({ check: 'osv', detail: 'Vulnerability verification did not complete.' })
  }

  report.repository = await verifyRepository(metadata.repository, {
    fetchImpl,
    expectedLatestVersion: metadata.latestVersion,
  })
  report.checks.repository = report.repository.status
  if (report.repository.status === 'NEEDS_REVIEW') {
    report.warnings.push(report.repository.reason ?? 'The declared repository could not be verified.')
  } else if (report.repository.status === 'NOT_APPLICABLE') {
    report.warnings.push('No verifiable GitHub repository was declared; this is not by itself evidence of maliciousness.')
  } else if (report.repository.releaseComparison?.status === 'NOT_AVAILABLE') {
    report.warnings.push('The GitHub repository has no latest release available for version comparison.')
  }

  if (!versionExists) {
    report.checks.version = 'NEEDS_REVIEW'
  }
  Object.assign(report, calculateVerdict(report))
  return report
}

export function createPackageVerifier({ fetchImpl = fetch, cacheInstance = cache, now = Date.now } = {}) {
  return async function verifyPackage(input, { signal } = {}) {
    const errors = validatePackageInput(input)
    if (errors.length) {
      const error = new TypeError(errors.join(' '))
      error.status = 400
      error.details = errors
      throw error
    }

    const packageName = input.packageName.trim()
    const version = input.version?.trim() || 'latest'
    const { ecosystem } = input
    const key = `${ecosystem}:${packageName}:${version}`
    const cached = cacheInstance.get(key)
    if (cached) return cached

    const scopedFetch = signal
      ? (url, options = {}) => fetchImpl(url, {
          ...options,
          signal: options.signal
            ? AbortSignal.any([options.signal, signal])
            : signal,
        })
      : fetchImpl
    const report = await verifyUncached({
      packageName,
      version,
      ecosystem,
      fetchImpl: scopedFetch,
      now: now(),
    })
    if (report.verdict !== 'NEEDS_REVIEW') {
      cacheInstance.set(key, report)
    }
    return report
  }
}

export const verifyPackage = createPackageVerifier({ fetchImpl: fetch, cacheInstance: cache, now: Date.now })
