import { createHash } from 'node:crypto'
import { mkdir, readFile, readdir, stat, writeFile } from 'node:fs/promises'
import { join, relative, sep } from 'node:path'
import * as tar from 'tar'
import { fetchJson } from './utils/http.js'

const maxArchiveBytes = 10 * 1024 * 1024
const maxExpandedBytes = 40 * 1024 * 1024
const maxFileBytes = 2 * 1024 * 1024
const maxEntries = 2_000
const maxScannedFiles = 500
const sourceExtensions = new Set(['.js', '.cjs', '.mjs', '.ts', '.py', '.sh', '.json'])
const suspiciousPatterns = [
  { id: 'dynamic-code-evaluation', pattern: /\beval\s*\(|\bnew\s+Function\s*\(/g },
  { id: 'process-execution-api', pattern: /\bchild_process\b|\bsubprocess\b|\bos\.system\s*\(/g },
  { id: 'environment-access', pattern: /\bprocess\.env\b|\bos\.environ\b/g },
  { id: 'encoded-payload-decoding', pattern: /\b(?:atob|b64decode|base64\.decode)\s*\(/g },
  { id: 'network-client-api', pattern: /\b(?:https?\.request|fetch\s*\(|requests\.(?:get|post)|urllib\.request)\b/g },
]

function artifactUrl(value, ecosystem) {
  let parsed
  try {
    parsed = new URL(value)
  } catch {
    return null
  }
  const permittedHost = ecosystem === 'npm'
    ? parsed.hostname === 'registry.npmjs.org' && parsed.pathname.endsWith('.tgz')
    : parsed.hostname === 'files.pythonhosted.org' &&
      (parsed.pathname.endsWith('.tar.gz') || parsed.pathname.endsWith('.tgz'))
  if (!permittedHost || parsed.protocol !== 'https:' || parsed.port ||
      parsed.username || parsed.password || parsed.search || parsed.hash) {
    return null
  }
  return parsed.href
}

async function resolveArtifact({ packageName, version, ecosystem, fetchImpl, signal }) {
  if (ecosystem === 'npm') {
    const encodedName = encodeURIComponent(packageName)
    const packageUrl = `https://registry.npmjs.org/${encodedName}`
    const packageMetadata = await fetchJson(fetchImpl, packageUrl, { signal })
    const resolvedVersion = version === 'latest' ? packageMetadata['dist-tags']?.latest : version
    if (typeof resolvedVersion !== 'string') return { missing: true, resolvedVersion: null }
    const versionUrl = `https://registry.npmjs.org/${encodedName}/${encodeURIComponent(resolvedVersion)}`
    const versionMetadata = await fetchJson(fetchImpl, versionUrl, { signal })
    const url = artifactUrl(versionMetadata.dist?.tarball, ecosystem)
    if (!url || typeof versionMetadata.dist?.integrity !== 'string') {
      return { unsupported: true, resolvedVersion, registryUrl: versionUrl }
    }
    return {
      resolvedVersion,
      url,
      integrity: versionMetadata.dist.integrity,
      registryUrl: versionUrl,
      packageUrl,
    }
  }

  const packageUrl = version === 'latest'
    ? `https://pypi.org/pypi/${encodeURIComponent(packageName)}/json`
    : `https://pypi.org/pypi/${encodeURIComponent(packageName)}/${encodeURIComponent(version)}/json`
  const metadata = await fetchJson(fetchImpl, packageUrl, { signal })
  const resolvedVersion = version === 'latest' ? metadata.info?.version : version
  const files = metadata.urls ?? []
  const source = files.find((file) => file.packagetype === 'sdist')
  const url = artifactUrl(source?.url, ecosystem)
  const digest = source?.digests?.sha256
  if (!url || typeof digest !== 'string') {
    return { unsupported: true, resolvedVersion, registryUrl: packageUrl }
  }
  return {
    resolvedVersion,
    url,
    integrity: `sha256-${digest}`,
    registryUrl: packageUrl,
    packageUrl,
  }
}

async function downloadArtifact({ url, integrity, ecosystem, fetchImpl, signal, destination }) {
  const safeUrl = artifactUrl(url, ecosystem)
  if (!safeUrl) throw new Error('The registry supplied an artifact URL outside the approved host and path policy.')

  const response = await fetchImpl(safeUrl, {
    headers: { accept: 'application/octet-stream', 'user-agent': 'slopsquat-shield/1.0' },
    signal,
  })
  if (!response.ok) throw new Error(`The package registry returned HTTP ${response.status} for the artifact.`)
  if (response.redirected && !artifactUrl(response.url, ecosystem)) {
    throw new Error('The package artifact redirected outside the approved host and path policy.')
  }
  const contentLength = Number(response.headers.get('content-length'))
  if (Number.isFinite(contentLength) && contentLength > maxArchiveBytes) {
    throw new Error('The package archive exceeds the 10 MB download limit.')
  }

  const chunks = []
  let total = 0
  if (!response.body) throw new Error('The package registry returned an empty artifact response.')
  for await (const chunk of response.body) {
    const buffer = Buffer.from(chunk)
    total += buffer.byteLength
    if (total > maxArchiveBytes) {
      await response.body.cancel().catch(() => {})
      throw new Error('The package archive exceeds the 10 MB download limit.')
    }
    chunks.push(buffer)
  }
  const archive = Buffer.concat(chunks)
  const [algorithm, expected] = integrity.split('-', 2)
  const normalizedAlgorithm = algorithm.toLowerCase()
  if (!['sha512', 'sha256'].includes(normalizedAlgorithm) || !expected) {
    throw new Error('The registry artifact does not provide a supported integrity digest.')
  }
  const actual = createHash(normalizedAlgorithm).update(archive).digest(
    normalizedAlgorithm === 'sha512' ? 'base64' : 'hex',
  )
  if (actual !== expected) throw new Error('The package archive integrity check failed.')
  await writeFile(destination, archive, { flag: 'wx' })
  return { bytes: total, sha256: createHash('sha256').update(archive).digest('hex') }
}

function safeArchivePath(value) {
  if (typeof value !== 'string' || value.includes('\0') || value.includes('\\') ||
      value.startsWith('/') || /^[A-Za-z]:/.test(value)) return false
  const parts = value.split('/')
  return parts.every((part) => part !== '..' && part !== '.')
}

async function listArchive(archivePath) {
  const files = []
  let entryCount = 0
  let expandedBytes = 0
  let rejectedEntry = false
  const paths = new Set()
  await tar.t({
    file: archivePath,
    strict: true,
    onReadEntry(entry) {
      entryCount += 1
      if (entryCount > maxEntries || !safeArchivePath(entry.path) || paths.has(entry.path)) {
        rejectedEntry = true
      }
      paths.add(entry.path)
      if (['File', 'OldFile', 'ContiguousFile'].includes(entry.type)) {
        expandedBytes += Number(entry.size) || 0
        if (expandedBytes > maxExpandedBytes || Number(entry.size) > maxFileBytes) rejectedEntry = true
        files.push({ path: entry.path, size: Number(entry.size) || 0, type: entry.type })
      } else if (!['Directory', 'GNUDumpDir'].includes(entry.type)) {
        rejectedEntry = true
      }
    },
  })
  if (rejectedEntry) throw new Error('The archive contains unsafe paths, links, special files, or exceeds extraction limits.')
  return { files, expandedBytes, entryCount }
}

async function extractAndScan(archivePath, destination, listedFiles) {
  const allowedPaths = new Set(listedFiles.map(({ path }) => path))
  await tar.x({
    file: archivePath,
    cwd: destination,
    strict: true,
    preservePaths: false,
    filter: (path, entry) =>
      allowedPaths.has(path) && ['File', 'OldFile', 'ContiguousFile'].includes(entry.type),
  })

  const findings = []
  const scanned = []
  let skippedLargeFiles = 0
  let scanLimitReached = false
  async function visit(directory) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const filePath = join(directory, entry.name)
      if (entry.isDirectory()) {
        await visit(filePath)
      } else if (entry.isFile()) {
        const extension = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
        if (!sourceExtensions.has(extension)) continue
        if (scanned.length >= maxScannedFiles) {
          scanLimitReached = true
          continue
        }
        const info = await stat(filePath)
        if (info.size > maxFileBytes) {
          skippedLargeFiles += 1
          continue
        }
        const content = await readFile(filePath, 'utf8')
        if (content.includes('\0')) continue
        const archiveRelativePath = relative(destination, filePath).split(sep).join('/')
        scanned.push(archiveRelativePath)
        for (const { id, pattern } of suspiciousPatterns) {
          pattern.lastIndex = 0
          const matches = [...content.matchAll(pattern)]
          if (matches.length) {
            findings.push({
              type: id,
              path: archiveRelativePath,
              occurrences: Math.min(matches.length, 20),
              detail: 'A potentially sensitive API reference was found in source text; this is not proof of malicious behavior.',
            })
          }
        }
      }
    }
  }
  await visit(destination)
  return { findings, scanned, scanLimitReached, skippedLargeFiles }
}

function incompleteReport(input, reason, checks = {}) {
  return {
    package: input.packageName,
    ecosystem: input.ecosystem,
    version: input.version ?? 'latest',
    verdict: 'NEEDS_REVIEW',
    riskLevel: 'MEDIUM',
    checks: {
      registry: 'NEEDS_REVIEW',
      archiveIntegrity: 'NOT_RUN',
      archiveExtraction: 'NOT_RUN',
      staticInspection: 'NEEDS_REVIEW',
      ...checks,
    },
    archive: null,
    findings: [],
    warnings: [reason],
    limitations: [
      'Static inspection is not execution and cannot establish that a package is safe.',
      'Dynamic package testing is not implemented or attempted.',
    ],
    evidence: [],
    recommendation: 'Treat this incomplete inspection as requiring manual review.',
  }
}

export async function inspectPackageArchive(input, {
  fetchImpl = fetch,
  jobDirectory,
  signal,
} = {}) {
  let artifact
  try {
    artifact = await resolveArtifact({ ...input, fetchImpl, signal })
  } catch (error) {
    return incompleteReport(input, `Registry artifact metadata could not be retrieved: ${error.message}`)
  }
  if (artifact.missing) {
    return {
      ...incompleteReport(input, 'The requested version was not found in registry metadata.', {
        registry: 'NOT_FOUND',
      }),
      verdict: 'BLOCK',
      recommendation: 'Do not install this package version because the registry did not return it.',
    }
  }
  if (artifact.unsupported) {
    return incompleteReport(input, 'No supported integrity-verifiable source archive is available for this package version.', {
      registry: 'PASSED',
    })
  }
  if (!jobDirectory) throw new TypeError('An isolated temporary job directory is required.')

  const archivePath = join(jobDirectory, 'package-archive.tgz')
  const extractPath = join(jobDirectory, 'extracted')
  await mkdir(extractPath, { recursive: false })
  let downloaded
  let scan
  let archiveListing
  try {
    downloaded = await downloadArtifact({
      ...artifact,
      ecosystem: input.ecosystem,
      fetchImpl,
      signal,
      destination: archivePath,
    })
    archiveListing = await listArchive(archivePath)
    scan = await extractAndScan(archivePath, extractPath, archiveListing.files)
  } catch (error) {
    const integrityFailed = /integrity check failed/i.test(error.message)
    const report = incompleteReport(input, `Static archive inspection could not be completed: ${error.message}`, {
      registry: 'PASSED',
      archiveIntegrity: integrityFailed ? 'FAILED' : downloaded ? 'PASSED' : 'NEEDS_REVIEW',
      archiveExtraction: downloaded ? 'NEEDS_REVIEW' : 'NOT_RUN',
    })
    report.version = artifact.resolvedVersion
    return report
  }

  const warnings = scan.findings.length
    ? [`${scan.findings.length} potentially sensitive source-code pattern(s) require review.`]
    : []
  if (scan.scanLimitReached) warnings.push('The source-file scan reached its configured file-count limit.')
  if (!warnings.length) warnings.push('No configured static indicators were found; this is not evidence that the package is safe.')
  return {
    package: input.packageName,
    ecosystem: input.ecosystem,
    version: artifact.resolvedVersion,
    verdict: 'NEEDS_REVIEW',
    riskLevel: scan.findings.length ? 'MEDIUM' : 'LOW',
    checks: {
      registry: 'PASSED',
      archiveIntegrity: 'PASSED',
      archiveExtraction: 'PASSED',
      staticInspection: scan.findings.length || scan.scanLimitReached ? 'NEEDS_REVIEW' : 'PASSED',
    },
    archive: {
      source: artifact.registryUrl,
      bytes: downloaded.bytes,
      sha256: downloaded.sha256,
      entries: archiveListing.entryCount,
      expandedBytes: archiveListing.expandedBytes,
      scannedFiles: scan.scanned.length,
    },
    findings: scan.findings,
    warnings,
    limitations: [
      'Static inspection is not execution and cannot establish that a package is safe.',
      'Dynamic package testing is not implemented or attempted.',
    ],
    evidence: [{
      check: 'archiveIntegrity',
      source: artifact.registryUrl,
      detail: `The downloaded archive matched registry-provided integrity data (SHA-256 ${downloaded.sha256}).`,
    }],
    recommendation: 'Review the static indicators and package source before installation.',
  }
}
