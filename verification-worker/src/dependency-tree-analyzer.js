import { fetchJson } from './utils/http.js'
import { validatePackageInput } from './package-verifier.js'
import { getRegistryPackage } from './registry-service.js'

const ecosystemNames = { npm: 'npm', pypi: 'PyPI' }
const maximumLockfileBytes = 1_000_000
const maximumDependencies = 100
const registryConcurrency = 10

function packageNameFromLockPath(lockPath) {
  const marker = 'node_modules/'
  const index = lockPath.lastIndexOf(marker)
  if (index < 0) return null
  const parts = lockPath.slice(index + marker.length).split('/')
  if (parts[0]?.startsWith('@')) return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : null
  return parts[0] || null
}

export function parseNpmLockfile(lockfile) {
  let parsed
  try {
    parsed = JSON.parse(lockfile)
  } catch {
    throw new TypeError('The npm lockfile must contain valid JSON.')
  }
  if (![2, 3].includes(parsed.lockfileVersion) || !parsed.packages || typeof parsed.packages !== 'object') {
    throw new TypeError('Only npm package-lock.json files with lockfileVersion 2 or 3 are supported.')
  }
  const root = parsed.packages[''] ?? {}
  const directNames = new Set([
    ...Object.keys(root.dependencies ?? {}),
    ...Object.keys(root.devDependencies ?? {}),
    ...Object.keys(root.optionalDependencies ?? {}),
  ])
  return Object.entries(parsed.packages)
    .filter(([path, item]) => path && item && typeof item.version === 'string')
    .map(([path, item]) => {
      const name = packageNameFromLockPath(path)
      if (!name) return null
      return {
        name,
        version: item.version,
        direct: directNames.has(name) && path === `node_modules/${name}`,
        integrityPresent: typeof item.integrity === 'string',
        path,
      }
    })
    .filter(Boolean)
}

export function parsePyPiRequirements(lockfile) {
  const dependencies = []
  let continuedDependency = null
  for (const [index, rawLine] of lockfile.split(/\r?\n/).entries()) {
    const line = rawLine.replace(/\s+#.*$/, '').trim()
    if (!line) continue
    const continues = line.endsWith('\\')
    const content = continues ? line.slice(0, -1).trim() : line
    if (continuedDependency && !content.startsWith('--hash=')) {
      throw new TypeError(`requirements.txt line ${index + 1} must continue the previous package's hash options.`)
    }
    if (content.startsWith('--hash=')) {
      if (!continuedDependency) {
        throw new TypeError(`requirements.txt line ${index + 1} has a hash without a pinned package.`)
      }
      const hashes = [...content.matchAll(/--hash=sha256:([a-fA-F0-9]{64})/g)]
      const remaining = content.replace(/--hash=sha256:[a-fA-F0-9]{64}/g, '').trim()
      if (remaining.includes('--hash=')) {
        throw new TypeError(`requirements.txt line ${index + 1} has an invalid artifact hash.`)
      }
      if (!hashes.length || remaining) {
        throw new TypeError(`requirements.txt line ${index + 1} has an invalid artifact hash.`)
      }
      continuedDependency.hashes.push(...hashes.map((match) => match[1].toLowerCase()))
      continuedDependency.integrityPresent = true
      continuedDependency = continues ? continuedDependency : null
      continue
    }

    const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?==([A-Za-z0-9][A-Za-z0-9.!+_-]*)(?:\s+(.*))?$/.exec(content)
    if (!match) {
      throw new TypeError(`requirements.txt line ${index + 1} must pin a package with ==version.`)
    }
    const dependency = {
      name: match[1],
      version: match[2],
      direct: true,
      integrityPresent: false,
      hashes: [],
      path: `requirements.txt:${index + 1}`,
    }
    const trailing = match[3] ?? ''
    const hashes = [...trailing.matchAll(/--hash=sha256:([a-fA-F0-9]{64})/g)]
    if (trailing.replace(/--hash=sha256:[a-fA-F0-9]{64}/g, '').includes('--hash=')) {
      throw new TypeError(`requirements.txt line ${index + 1} has an invalid artifact hash.`)
    }
    if (trailing.replace(/--hash=sha256:[a-fA-F0-9]{64}/g, '').trim()) {
      throw new TypeError(`requirements.txt line ${index + 1} has unsupported options.`)
    }
    dependency.hashes.push(...hashes.map((hash) => hash[1].toLowerCase()))
    dependency.integrityPresent = dependency.hashes.length > 0
    dependencies.push(dependency)
    continuedDependency = continues ? dependency : null
  }
  if (continuedDependency) throw new TypeError('requirements.txt ends with an incomplete continuation line.')
  return dependencies
}

function dateAgeDays(date, now) {
  const timestamp = Date.parse(date ?? '')
  if (!Number.isFinite(timestamp) || timestamp > now) return null
  return Math.floor((now - timestamp) / 86_400_000)
}

async function checkFreshness(dependencies, ecosystem, fetchImpl, signal, now) {
  const results = []
  for (let offset = 0; offset < dependencies.length; offset += registryConcurrency) {
    const batch = dependencies.slice(offset, offset + registryConcurrency)
    const batchResults = await Promise.all(batch.map(async ({ name, version }) => {
      try {
        const metadata = await getRegistryPackage(name, ecosystem, fetchImpl)
        if (!metadata) {
          return {
            available: false,
            latestVersion: null,
            isLatest: false,
            packageAgeDays: null,
            versionAgeDays: null,
            status: 'NEEDS_REVIEW',
          }
        }
        const requestedRelease = metadata.releaseDates.find((release) => release.version === version)
        const latestRelease = metadata.releaseDates.find((release) => release.version === metadata.latestVersion)
        const releaseAges = metadata.releaseDates
          .map(({ date }) => dateAgeDays(date, now))
          .filter(Number.isInteger)
        const packageAgeDays = releaseAges.length ? Math.max(...releaseAges) : null
        const versionAgeDays = dateAgeDays(requestedRelease?.date, now)
        const versionExists = metadata.versions.includes(version)
        const isLatest = versionExists && version === metadata.latestVersion
        const status = versionExists && isLatest && packageAgeDays !== null &&
          versionAgeDays !== null && latestRelease
          ? 'PASSED'
          : 'NEEDS_REVIEW'
        return {
          available: versionExists,
          latestVersion: metadata.latestVersion,
          isLatest,
          packageAgeDays,
          versionAgeDays,
          status,
        }
      } catch {
        return {
          available: null,
          latestVersion: null,
          isLatest: null,
          packageAgeDays: null,
          versionAgeDays: null,
          status: 'NEEDS_REVIEW',
        }
      }
    }))
    results.push(...batchResults)
  }
  return results
}

export async function analyzeDependencyTree(input, {
  fetchImpl = fetch,
  signal,
  now = Date.now,
} = {}) {
  if (!input || typeof input !== 'object' ||
      !['npm', 'pypi'].includes(input.ecosystem) ||
      typeof input.lockfile !== 'string' ||
      !['npm-package-lock', 'requirements'].includes(input.format) ||
      (input.ecosystem === 'npm' && input.format !== 'npm-package-lock') ||
      (input.ecosystem === 'pypi' && input.format !== 'requirements')) {
    const error = new TypeError('Provide an npm package-lock.json or a pinned PyPI requirements.txt.')
    error.status = 400
    throw error
  }
  if (Buffer.byteLength(input.lockfile) > maximumLockfileBytes) {
    const error = new TypeError('The lockfile exceeds the 1 MB analysis limit.')
    error.status = 413
    throw error
  }

  let dependencies
  try {
    dependencies = input.ecosystem === 'npm'
      ? parseNpmLockfile(input.lockfile)
      : parsePyPiRequirements(input.lockfile)
  } catch (error) {
    error.status = 400
    throw error
  }
  if (dependencies.length === 0 || dependencies.length > maximumDependencies) {
    const error = new TypeError(`The lockfile must contain between 1 and ${maximumDependencies} pinned dependencies.`)
    error.status = 400
    throw error
  }
  for (const dependency of dependencies) {
    const errors = validatePackageInput({
      packageName: dependency.name,
      version: dependency.version,
      ecosystem: input.ecosystem,
    })
    if (errors.length) {
      const error = new TypeError(`The lockfile contains an invalid package entry: ${errors.join(' ')}`)
      error.status = 400
      throw error
    }
  }

  const queries = dependencies.map(({ name, version }) => ({
    package: { name, ecosystem: ecosystemNames[input.ecosystem] },
    version,
  }))
  const requestUrl = 'https://api.osv.dev/v1/querybatch'
  const fetchWithSignal = signal
    ? (url, options = {}) => fetchImpl(url, {
        ...options,
        signal: options.signal ? AbortSignal.any([options.signal, signal]) : signal,
      })
    : fetchImpl
  const freshnessPromise = checkFreshness(dependencies, input.ecosystem, fetchWithSignal, signal, now())
  let advisoryResults
  try {
    const [response, freshness] = await Promise.all([
      fetchJson(fetchWithSignal, requestUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries }),
      }),
      freshnessPromise,
    ])
    if (!Array.isArray(response.results) || response.results.length !== dependencies.length) {
      throw new Error('OSV returned an incomplete dependency batch response.')
    }
    advisoryResults = response.results
    const resultsWithFreshness = dependencies.map((dependency, index) => ({
      ...dependency,
      freshness: freshness[index],
    }))
    const freshnessIncomplete = freshness.some(({ status }) => status !== 'PASSED')
    return await buildTreeReport({
      dependencies: resultsWithFreshness,
      advisoryResults,
      ecosystem: input.ecosystem,
      requestUrl,
      freshnessIncomplete,
    })
  } catch (error) {
    const freshness = await freshnessPromise
    return {
      reportType: 'dependency-tree',
      ecosystem: input.ecosystem,
      dependencyCount: dependencies.length,
      directDependencyCount: dependencies.filter(({ direct }) => direct).length,
      transitiveDependencyCount: dependencies.filter(({ direct }) => !direct).length,
      dependencies: dependencies.map(({ name, version, direct, integrityPresent, path }, index) => ({
        name,
        version,
        direct,
        integrityPresent,
        path,
        freshness: freshness[index],
        advisories: [],
        advisoryStatus: 'NEEDS_REVIEW',
      })),
      checks: { lockfile: 'PASSED', osv: 'NEEDS_REVIEW', freshness: 'NEEDS_REVIEW' },
      analysisStatus: 'NEEDS_REVIEW',
      warnings: [
        'OSV batch lookup failed; known vulnerabilities could not be assessed.',
        ...(freshness.some(({ status }) => status !== 'PASSED')
          ? ['One or more package freshness checks were unavailable or did not match the latest registry version.']
          : []),
      ],
      limitations: ['Registry metadata and OSV results can be incomplete or change after this report.'],
      evidence: [{ check: 'osv', source: requestUrl, detail: error.message }],
      recommendation: 'Retry the advisory lookup before adopting this dependency tree.',
    }
  }
}

async function buildTreeReport({
  dependencies,
  advisoryResults,
  ecosystem,
  requestUrl,
  freshnessIncomplete,
}) {
  const analyzed = dependencies.map((dependency, index) => {
    const advisories = (advisoryResults[index]?.vulns ?? []).map((vulnerability) => ({
      id: vulnerability.id,
      summary: vulnerability.summary ?? null,
      severity: vulnerability.database_specific?.severity ?? vulnerability.severity?.[0]?.score ?? null,
      aliases: vulnerability.aliases ?? [],
      references: (vulnerability.references ?? []).map(({ url }) => url),
    }))
    return {
      ...dependency,
      advisories,
      advisoryStatus: advisories.length ? 'NEEDS_REVIEW' : 'PASSED',
    }
  })
  const findings = analyzed.filter(({ advisories }) => advisories.length)
  const missingIntegrity = analyzed.some(({ integrityPresent }) => !integrityPresent)
  const warnings = []
  if (findings.length) warnings.push(`${findings.length} dependency or dependencies have OSV advisory records.`)
  if (missingIntegrity) warnings.push('One or more lockfile entries do not contain a verified artifact integrity hash.')
  if (freshnessIncomplete) warnings.push('One or more package versions are not the current latest release or registry freshness data is incomplete.')

  return {
    reportType: 'dependency-tree',
    ecosystem,
    dependencyCount: analyzed.length,
    directDependencyCount: analyzed.filter(({ direct }) => direct).length,
    transitiveDependencyCount: analyzed.filter(({ direct }) => !direct).length,
    dependencies: analyzed,
    checks: {
      lockfile: 'PASSED',
      osv: findings.length ? 'NEEDS_REVIEW' : 'PASSED',
      integrity: missingIntegrity ? 'NEEDS_REVIEW' : 'PASSED',
      freshness: freshnessIncomplete ? 'NEEDS_REVIEW' : 'PASSED',
    },
    analysisStatus: findings.length || missingIntegrity || freshnessIncomplete
      ? 'NEEDS_REVIEW'
      : 'COMPLETED_WITHOUT_REPORTED_ADVISORIES_OR_STALENESS',
    warnings,
    limitations: ['Maintainer history and risks not represented by registry metadata or OSV were not assessed.'],
    evidence: [{
      check: 'osv',
      source: requestUrl,
      detail: `OSV batch queried ${analyzed.length} exact package versions.`,
    }],
    recommendation: findings.length || missingIntegrity || freshnessIncomplete
      ? 'Review advisory and integrity evidence before adopting this dependency tree.'
      : 'No OSV advisory or stale-version signal was found in the completed checks; this is not a guarantee of safety.',
  }
}
