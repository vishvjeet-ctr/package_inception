import { parseNpmLockfile, parsePyPiRequirements } from './dependency-tree-analyzer.js'
import { validatePackageInput } from './package-verifier.js'
import { env } from './config/env.js'

const maximumFileBytes = 1_000_000
const maximumTotalBytes = 3_000_000
const maximumChangedPackages = 25
const supportedFiles = [
  ['npmManifest', 'package.json'],
  ['npmLockfile', 'package-lock.json'],
  ['pypiRequirements', 'requirements.txt'],
]

function assertSources(input) {
  if (!input || typeof input !== 'object' || !input.sources || typeof input.sources !== 'object') {
    const error = new TypeError('Policy check requires base and current package manifest/lockfile contents.')
    error.status = 400
    throw error
  }
  let totalBytes = 0
  for (const [key] of supportedFiles) {
    const file = input.sources[key]
    if (!file || typeof file !== 'object' ||
        typeof file.base !== 'string' || typeof file.current !== 'string') {
      const error = new TypeError(`Policy check source "${key}" must include base and current text.`)
      error.status = 400
      throw error
    }
    for (const value of [file.base, file.current]) {
      const bytes = Buffer.byteLength(value)
      if (bytes > maximumFileBytes) {
        const error = new TypeError(`Policy check source "${key}" exceeds the 1 MB per-file limit.`)
        error.status = 413
        throw error
      }
      totalBytes += bytes
    }
  }
  if (totalBytes > maximumTotalBytes) {
    const error = new TypeError('Policy check input exceeds the 3 MB total size limit.')
    error.status = 413
    throw error
  }
}

function readNpmManifest(contents, label) {
  if (!contents) return new Map()
  let manifest
  try {
    manifest = JSON.parse(contents)
  } catch {
    const error = new TypeError(`${label} package.json is not valid JSON.`)
    error.status = 400
    throw error
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    const error = new TypeError(`${label} package.json must contain a JSON object.`)
    error.status = 400
    throw error
  }
  const dependencies = new Map()
  for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const section = manifest[key] ?? {}
    if (!section || typeof section !== 'object' || Array.isArray(section)) {
      const error = new TypeError(`${label} package.json field "${key}" must be an object.`)
      error.status = 400
      throw error
    }
    for (const [name, range] of Object.entries(section)) {
      if (typeof range !== 'string') {
        const error = new TypeError(`${label} package.json dependency "${name}" must have a string version range.`)
        error.status = 400
        throw error
      }
      dependencies.set(name, range)
    }
  }
  return dependencies
}

function parseLockfile(contents, ecosystem, label) {
  if (!contents) return []
  try {
    return ecosystem === 'npm'
      ? parseNpmLockfile(contents)
      : parsePyPiRequirements(contents)
  } catch (error) {
    const invalid = new TypeError(`${label} lockfile is invalid: ${error.message}`)
    invalid.status = 400
    throw invalid
  }
}

function collectChanges(sources) {
  const changes = new Map()
  const add = (ecosystem, dependency) => {
    const key = `${ecosystem}:${dependency.name}:${dependency.version}`
    changes.set(key, {
      packageName: dependency.name,
      version: dependency.version,
      ecosystem,
      integrityPresent: Boolean(dependency.integrityPresent),
    })
  }

  const baseNpm = parseLockfile(sources.npmLockfile.base, 'npm', 'Base npm')
  const currentNpm = parseLockfile(sources.npmLockfile.current, 'npm', 'Current npm')
  const baseNpmByPath = new Map(baseNpm.map((dependency) => [dependency.path, dependency]))
  for (const dependency of currentNpm) {
    const previous = baseNpmByPath.get(dependency.path)
    if (!previous || previous.name !== dependency.name || previous.version !== dependency.version) {
      add('npm', dependency)
    }
  }

  const baseManifest = readNpmManifest(sources.npmManifest.base, 'Base')
  const currentManifest = readNpmManifest(sources.npmManifest.current, 'Current')
  for (const [name, range] of currentManifest) {
    if (baseManifest.get(name) === range) continue
    const locked = currentNpm.find(({ name: lockedName, direct, path }) =>
      lockedName === name && direct && path === `node_modules/${name}`,
    )
    if (!locked) {
      const error = new TypeError(`Changed direct dependency "${name}" has no exact version in the current package-lock.json.`)
      error.status = 400
      throw error
    }
    add('npm', locked)
  }

  const baseRequirements = parseLockfile(sources.pypiRequirements.base, 'pypi', 'Base PyPI')
  const currentRequirements = parseLockfile(sources.pypiRequirements.current, 'pypi', 'Current PyPI')
  const baseVersions = new Map(baseRequirements.map(({ name, version, hashes }) => [
    name.toLowerCase(),
    `${version}:${(hashes ?? []).join(',')}`,
  ]))
  for (const dependency of currentRequirements) {
    if (baseVersions.get(dependency.name.toLowerCase()) !==
        `${dependency.version}:${(dependency.hashes ?? []).join(',')}`) {
      add('pypi', dependency)
    }
  }

  return [...changes.values()]
}

function failedVerification(input, error) {
  return {
    packageName: input.packageName,
    version: input.version,
    ecosystem: input.ecosystem,
    verdict: 'NEEDS_REVIEW',
    checks: { validation: 'NEEDS_REVIEW' },
    warnings: [error.message],
    evidence: [],
    limitations: ['The package verification did not complete successfully.'],
  }
}

export function createDependencyPolicyChecker({ verifier }) {
  if (typeof verifier !== 'function') throw new TypeError('A package verifier must be provided.')
  return async function checkDependencyPolicy(input, { signal: parentSignal } = {}) {
    assertSources(input)
    const changed = collectChanges(input.sources)
    if (changed.length === 0) {
      return {
        reportType: 'dependency-policy',
        policyStatus: 'NO_CHANGES',
        checkedCount: 0,
        results: [],
        recommendation: 'No new or changed pinned npm/PyPI dependencies were found.',
      }
    }
    if (changed.length > maximumChangedPackages) {
      const error = new TypeError(`At most ${maximumChangedPackages} changed packages may be checked in one request.`)
      error.status = 400
      throw error
    }

    const results = []
    const deadline = AbortSignal.timeout(env.jobTimeoutMs)
    const signal = parentSignal ? AbortSignal.any([parentSignal, deadline]) : deadline
    for (let offset = 0; offset < changed.length; offset += 5) {
      const batch = changed.slice(offset, offset + 5)
      const batchResults = await Promise.all(batch.map(async (dependency) => {
        const validationErrors = validatePackageInput(dependency)
        if (validationErrors.length) return failedVerification(dependency, new Error(validationErrors.join(' ')))
        try {
          const report = await verifier(dependency, { signal })
          if (dependency.integrityPresent) return report
          return {
            ...report,
            verdict: 'NEEDS_REVIEW',
            checks: { ...report.checks, lockfileIntegrity: 'NEEDS_REVIEW' },
            warnings: [
              ...(report.warnings ?? []),
              'The changed dependency does not have a lockfile integrity hash.',
            ],
          }
        } catch (error) {
          return failedVerification(dependency, error)
        }
      }))
      results.push(...batchResults)
    }

    const allAllowed = results.every(({ verdict }) => verdict === 'ALLOW')
    const blocked = results.some(({ verdict }) => verdict === 'BLOCK')
    return {
      reportType: 'dependency-policy',
      policyStatus: allAllowed ? 'PASSED' : 'FAILED',
      verdict: allAllowed ? 'ALLOW' : blocked ? 'BLOCK' : 'NEEDS_REVIEW',
      checkedCount: results.length,
      results,
      recommendation: allAllowed
        ? 'All changed package versions passed the configured package-verification checks.'
        : 'At least one changed package version did not pass the configured verification policy.',
      limitations: ['An ALLOW result covers only the checks recorded for each exact package version.'],
    }
  }
}
