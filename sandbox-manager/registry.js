import { createHash } from 'node:crypto'
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https'
import { request as httpRequest } from 'node:http'
import { connect as tlsConnect } from 'node:tls'
import { gunzipSync } from 'node:zlib'

const MAX_METADATA_BYTES = 2 * 1024 * 1024
const MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
const MAX_EXPANDED_BYTES = 40 * 1024 * 1024
const MAX_FILE_BYTES = 2 * 1024 * 1024
const MAX_ENTRIES = 2000
const MAX_SCANNED_FILES = 500
const MAX_FINDINGS = 200
const MAX_FINDING_OCCURRENCES = 20
const MAX_FINDING_LINES = 5
const SOURCE_EXTENSIONS = new Set(['.js', '.cjs', '.mjs', '.ts', '.py', '.sh', '.json'])
const INDICATORS = [
  ['dynamic-code-evaluation', /\beval\s*\(|\bnew\s+Function\s*\(/g],
  ['process-execution-api', /\bchild_process\b|\bsubprocess\b|\bos\.system\s*\(/g],
  ['environment-access', /\bprocess\.env\b|\bos\.environ\b/g],
  ['encoded-payload-decoding', /\b(?:atob|b64decode|base64\.decode)\s*\(/g],
  ['network-client-api', /\b(?:https?\.request|fetch\s*\(|requests\.(?:get|post)|urllib\.request)\b/g],
]

function proxyTunnelAgent(proxyAddress, signal, cleanupFunctions) {
  let proxy
  try {
    proxy = new URL(proxyAddress)
  } catch {
    throw new Error('HTTPS_PROXY must be a valid HTTP proxy URL.')
  }
  if (proxy.protocol !== 'http:' || proxy.username || proxy.password ||
      proxy.search || proxy.hash) {
    throw new Error('HTTPS_PROXY must be an HTTP proxy URL without embedded credentials.')
  }
  const agent = new HttpsAgent({ keepAlive: false })
  agent.createConnection = (options, callback) => {
    let settled = false
    const fail = (error) => {
      if (settled) return
      settled = true
      callback(error)
    }
    const tunnelRequest = httpRequest({
      hostname: proxy.hostname,
      port: proxy.port || 80,
      method: 'CONNECT',
      path: `${options.hostname}:443`,
      headers: { host: `${options.hostname}:443` },
    })
    const abortTunnel = () => {
      tunnelRequest.destroy(signal.reason || new Error('Request aborted.'))
      fail(signal.reason || new Error('Request aborted.'))
    }
    if (signal) {
      if (signal.aborted) {
        abortTunnel()
        return undefined
      }
      signal.addEventListener('abort', abortTunnel, { once: true })
      cleanupFunctions.push(() => signal.removeEventListener('abort', abortTunnel))
    }
    tunnelRequest.once('connect', (response, socket) => {
      if (signal) signal.removeEventListener('abort', abortTunnel)
      if (response.statusCode !== 200) {
        socket.destroy()
        fail(new Error(`HTTPS proxy CONNECT returned ${response.statusCode}.`))
        return
      }
      const secureSocket = tlsConnect({ socket, servername: options.hostname })
      secureSocket.once('secureConnect', () => {
        if (settled) {
          secureSocket.destroy()
          return
        }
        settled = true
        callback(null, secureSocket)
      })
      secureSocket.once('error', fail)
      if (signal) {
        const abortSocket = () => secureSocket.destroy(signal.reason || new Error('Request aborted.'))
        if (signal.aborted) abortSocket()
        else signal.addEventListener('abort', abortSocket, { once: true })
        cleanupFunctions.push(() => signal.removeEventListener('abort', abortSocket))
      }
    })
    tunnelRequest.once('error', (error) => {
      if (signal) signal.removeEventListener('abort', abortTunnel)
      fail(error)
    })
    tunnelRequest.setTimeout(10000, () => tunnelRequest.destroy(new Error('HTTPS proxy timed out.')))
    tunnelRequest.end()
    return undefined
  }
  return agent
}

function requestHttps(url, { proxyUrl, signal, maxBytes }) {
  if (!proxyUrl) return Promise.reject(new Error('HTTPS_PROXY is not configured.'))
  const cleanupFunctions = []
  const agent = proxyTunnelAgent(proxyUrl, signal, cleanupFunctions)
  return new Promise((resolve, reject) => {
    let total = 0
    const chunks = []
    let settled = false
    const finish = (error, value) => {
      if (settled) return
      settled = true
      agent.destroy()
      for (const cleanup of cleanupFunctions) cleanup()
      if (error) reject(error)
      else resolve(value)
    }
    const request = httpsRequest(url, { agent, method: 'GET', headers: {
      accept: 'application/json, application/octet-stream',
      'user-agent': 'slopsquat-sandbox-manager/1.0',
    } }, (response) => {
      response.once('error', (error) => finish(error))
      if (response.statusCode < 200 || response.statusCode >= 300) {
        response.resume()
        finish(new Error(`Fixed package registry returned HTTP ${response.statusCode}.`))
        return
      }
      const declaredLength = Number(response.headers['content-length'])
      if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
        response.destroy(new Error('Registry response exceeds configured size limits.'))
        return
      }
      response.on('data', (chunk) => {
        total += chunk.length
        if (total > maxBytes) {
          response.destroy(new Error('Registry response exceeds configured size limits.'))
          return
        }
        chunks.push(chunk)
      })
      response.once('end', () => finish(null, Buffer.concat(chunks)))
    })
    request.setTimeout(15000, () => request.destroy(new Error('Package registry request timed out.')))
    request.once('error', (error) => finish(error))
    if (signal) {
      const abortRequest = () => request.destroy(signal.reason || new Error('Request aborted.'))
      if (signal.aborted) abortRequest()
      else signal.addEventListener('abort', abortRequest, { once: true })
      cleanupFunctions.push(() => signal.removeEventListener('abort', abortRequest))
    }
    request.end()
  })
}

function exactRegistryUrl(url, host) {
  let parsed
  try {
    parsed = new URL(url)
  } catch {
    return null
  }
  if (parsed.protocol !== 'https:' || parsed.hostname !== host || parsed.port ||
      parsed.username || parsed.password || parsed.search || parsed.hash ||
      parsed.pathname.includes('\\') || /(?:^|\/)\.\.?(?:\/|$)/.test(parsed.pathname)) {
    return null
  }
  return parsed.href
}

function normalizedName(name) {
  return name.toLowerCase().replace(/[-_.]+/g, '-')
}

async function fetchJson(url, options, requestImpl) {
  const data = await requestImpl(url, { ...options, maxBytes: MAX_METADATA_BYTES })
  try {
    return JSON.parse(data.toString('utf8'))
  } catch {
    throw new Error('Fixed package registry returned invalid JSON.')
  }
}

export class FixedRegistryClient {
  constructor({ httpsProxy = process.env.HTTPS_PROXY || process.env.https_proxy || '',
    requestImpl = requestHttps } = {}) {
    this.httpsProxy = httpsProxy
    this.requestImpl = requestImpl
  }

  async fetchArtifact(input, { signal } = {}) {
    const proxyUrl = this.httpsProxy
    const options = { proxyUrl, signal }
    let artifactUrl
    let integrity
    let registryUrl

    if (input.ecosystem === 'npm') {
      const encodedName = encodeURIComponent(input.packageName)
      const metadataUrl = `https://registry.npmjs.org/${encodedName}/${encodeURIComponent(input.version)}`
      registryUrl = exactRegistryUrl(metadataUrl, 'registry.npmjs.org')
      const metadata = await fetchJson(registryUrl, options, this.requestImpl)
      if (metadata.name !== input.packageName || metadata.version !== input.version) {
        throw new Error('Registry metadata did not match the requested exact package and version.')
      }
      artifactUrl = exactRegistryUrl(metadata.dist?.tarball, 'registry.npmjs.org')
      if (!artifactUrl || !/^\/(?:@[^/]+\/)?[^/]+\/-\/[^/]+\.tgz$/.test(
        decodeURIComponent(new URL(artifactUrl).pathname),
      )) {
        throw new Error('npm registry supplied an artifact outside the approved tarball path policy.')
      }
      integrity = metadata.dist?.integrity
    } else {
      const metadataUrl = `https://pypi.org/pypi/${encodeURIComponent(input.packageName)}/${encodeURIComponent(input.version)}/json`
      registryUrl = exactRegistryUrl(metadataUrl, 'pypi.org')
      const metadata = await fetchJson(registryUrl, options, this.requestImpl)
      if (metadata.info?.version !== input.version ||
          normalizedName(metadata.info?.name || '') !== normalizedName(input.packageName)) {
        throw new Error('Registry metadata did not match the requested exact package and version.')
      }
      const source = Array.isArray(metadata.urls)
        ? metadata.urls.find((file) => file.packagetype === 'sdist')
        : null
      artifactUrl = exactRegistryUrl(source?.url, 'files.pythonhosted.org')
      if (!artifactUrl || !/^\/packages\/[A-Za-z0-9._/-]+\.(?:tar\.gz|tgz)$/.test(
        new URL(artifactUrl).pathname,
      )) {
        throw new Error('PyPI supplied an artifact outside the approved source archive policy.')
      }
      integrity = source?.digests?.sha256
    }

    const archive = await this.requestImpl(artifactUrl, {
      ...options,
      maxBytes: MAX_ARTIFACT_BYTES,
    })
    const digest = verifyIntegrity(archive, integrity, input.ecosystem)
    return {
      archive,
      sha256: digest.sha256,
      registryUrl,
      artifactHost: new URL(artifactUrl).hostname,
    }
  }
}

function verifyIntegrity(archive, integrity, ecosystem) {
  if (!Buffer.isBuffer(archive)) throw new Error('Registry client did not return an artifact buffer.')
  if (archive.length > MAX_ARTIFACT_BYTES) throw new Error('Package artifact exceeds the 10 MB limit.')
  let algorithm
  let expected
  let actual
  if (ecosystem === 'npm' && typeof integrity === 'string') {
    const entries = integrity.split(/\s+/)
    const supported = entries.map((entry) => entry.match(/^(sha512|sha256)-([A-Za-z0-9+/]+={0,2})$/))
      .filter(Boolean)
    const selected = supported.find((match) => match[1] === 'sha512') || supported[0]
    if (selected) {
      algorithm = selected[1]
      expected = selected[2]
      actual = createHash(algorithm).update(archive).digest('base64')
    }
  } else if (ecosystem === 'pypi' && typeof integrity === 'string' &&
      /^[a-f0-9]{64}$/i.test(integrity)) {
    algorithm = 'sha256'
    expected = integrity.toLowerCase()
    actual = createHash(algorithm).update(archive).digest('hex')
  }
  if (!actual || actual !== expected) {
    throw new Error('Package archive did not match the fixed registry integrity digest.')
  }
  return { sha256: createHash('sha256').update(archive).digest('hex') }
}

function octalValue(field) {
  const text = field.toString('ascii').replace(/\0.*$/, '').trim()
  if (!text) return 0
  if (!/^[0-7]+$/.test(text)) throw new Error('Invalid tar archive size field.')
  return Number.parseInt(text, 8)
}

function paxPath(data) {
  let offset = 0
  let path
  while (offset < data.length) {
    const space = data.indexOf(0x20, offset)
    if (space < 0) throw new Error('Invalid PAX archive header.')
    const length = Number.parseInt(data.subarray(offset, space).toString('ascii'), 10)
    if (!Number.isInteger(length) || length <= space - offset + 1 ||
        offset + length > data.length || data[offset + length - 1] !== 0x0a) {
      throw new Error('Invalid PAX archive header.')
    }
    const record = data.subarray(space + 1, offset + length - 1).toString('utf8')
    if (record.startsWith('path=')) path = record.slice(5)
    offset += length
  }
  return path
}

function validateArchivePath(value) {
  return typeof value === 'string' && value.length > 0 && !value.includes('\0') &&
    !value.includes('\\') && !value.startsWith('/') && !/^[A-Za-z]:/.test(value) &&
    value.split('/').every((part) => part !== '..' && part !== '.')
}

function findOccurrences(content, pattern) {
  pattern.lastIndex = 0
  let count = 0
  let lineNumber = 1
  let cursor = 0
  const lineNumbers = []

  for (const match of content.matchAll(pattern)) {
    const segment = content.slice(cursor, match.index)
    for (const character of segment) {
      if (character === '\n') lineNumber += 1
    }
    cursor = match.index + match[0].length
    count += 1
    if (lineNumbers.length < MAX_FINDING_LINES && !lineNumbers.includes(lineNumber)) {
      lineNumbers.push(lineNumber)
    }
    if (count > MAX_FINDING_OCCURRENCES) {
      return {
        occurrences: MAX_FINDING_OCCURRENCES,
        occurrencesTruncated: true,
        lineNumbers,
      }
    }
  }

  return { occurrences: count, occurrencesTruncated: false, lineNumbers }
}

export function inspectTarGzip(archive, ecosystem) {
  let expanded
  try {
    expanded = gunzipSync(archive, { maxOutputLength: MAX_EXPANDED_BYTES + 1 })
  } catch {
    return {
      status: 'INCONCLUSIVE',
      findings: [],
      findingsTruncated: false,
      occurrencesTruncated: false,
      scannedFiles: 0,
      reason: 'Archive decompression failed or exceeded its expansion limit.',
    }
  }
  if (expanded.length > MAX_EXPANDED_BYTES) {
    return {
      status: 'INCONCLUSIVE',
      findings: [],
      findingsTruncated: false,
      occurrencesTruncated: false,
      scannedFiles: 0,
      reason: 'Expanded archive exceeds the 40 MB limit.',
    }
  }

  const findings = []
  const seen = new Set()
  let offset = 0
  let entryCount = 0
  let scannedFiles = 0
  let pendingPaxPath
  let incomplete = false
  let findingsTruncated = false
  let occurrencesTruncated = false
  let manifest = null
  let manifestError = null
  try {
    while (offset + 512 <= expanded.length) {
      const header = expanded.subarray(offset, offset + 512)
      if (header.every((byte) => byte === 0)) break
      entryCount += 1
      if (entryCount > MAX_ENTRIES) throw new Error('Archive entry count exceeds the configured limit.')
      const checksum = octalValue(header.subarray(148, 156))
      let calculatedChecksum = 0
      for (let index = 0; index < header.length; index += 1) {
        calculatedChecksum += index >= 148 && index < 156 ? 0x20 : header[index]
      }
      if (checksum !== calculatedChecksum) throw new Error('Archive header checksum is invalid.')
      const name = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '')
      const prefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '')
      const type = String.fromCharCode(header[156] || 48)
      const size = octalValue(header.subarray(124, 136))
      const dataOffset = offset + 512
      const end = dataOffset + size
      const next = dataOffset + Math.ceil(size / 512) * 512
      if (end > expanded.length || next > expanded.length) throw new Error('Archive entry exceeds the available data.')
      const path = pendingPaxPath || [prefix, name].filter(Boolean).join('/')
      pendingPaxPath = undefined
      if (type === 'x') {
        pendingPaxPath = paxPath(expanded.subarray(dataOffset, end))
        offset = next
        continue
      }
      if (type === 'g') {
        offset = next
        continue
      }
      if (!validateArchivePath(path) || seen.has(path)) throw new Error('Archive contains an unsafe or duplicate path.')
      seen.add(path)
      if (['0', '\0', '7'].includes(type)) {
        if (size > MAX_FILE_BYTES) {
          incomplete = true
        } else {
          const base = path.split('/').pop()
          const extension = base.includes('.') ? base.slice(base.lastIndexOf('.')).toLowerCase() : ''
          if (path === 'package/package.json' && ecosystem === 'npm') {
            try {
              const parsed = JSON.parse(expanded.subarray(dataOffset, end).toString('utf8'))
              if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                throw new Error('npm manifest must be an object.')
              }
              manifest = { name: parsed.name, version: parsed.version }
            } catch {
              manifestError = 'The npm archive contains an invalid package manifest.'
            }
          }
          if (SOURCE_EXTENSIONS.has(extension) && scannedFiles < MAX_SCANNED_FILES) {
            const content = expanded.subarray(dataOffset, end).toString('utf8')
            scannedFiles += 1
            for (const [id, pattern] of INDICATORS) {
              const occurrenceResult = findOccurrences(content, pattern)
              if (occurrenceResult.occurrencesTruncated) occurrencesTruncated = true
              if (occurrenceResult.occurrences) {
                if (findings.length >= MAX_FINDINGS) {
                  incomplete = true
                  findingsTruncated = true
                  continue
                }
                findings.push({
                  type: id,
                  path,
                  ...occurrenceResult,
                  detail: 'Potentially sensitive API references were found in source text; this does not establish malicious behavior.',
                })
              }
            }
          }
        }
      } else if (!['5'].includes(type)) {
        throw new Error('Archive contains a link, special file, or unsupported tar entry.')
      }
      offset = next
    }
  } catch (error) {
    return {
      status: 'INCONCLUSIVE',
      findings,
      findingsTruncated,
      occurrencesTruncated,
      scannedFiles,
      reason: error.message,
    }
  }
  if (entryCount === 0) {
    return {
      status: 'INCONCLUSIVE',
      findings,
      findingsTruncated,
      occurrencesTruncated,
      scannedFiles,
      reason: 'Archive contained no tar entries.',
    }
  }
  if (scannedFiles >= MAX_SCANNED_FILES) incomplete = true
  const warnings = []
  if (incomplete) warnings.push('One or more configured scan limits were reached; inspection may be incomplete.')
  if (findingsTruncated) warnings.push(`The findings list was capped at ${MAX_FINDINGS} entries; additional indicators may be present.`)
  if (occurrencesTruncated) warnings.push(`Per-finding occurrence counts were capped at ${MAX_FINDING_OCCURRENCES}.`)
  if (!warnings.length) {
    warnings.push(findings.length
      ? 'Static indicators need manual review; their presence alone does not prove malicious behavior.'
      : 'No configured static indicators were found; this is not evidence that the package is safe.')
  }
  return {
    status: findings.length || incomplete ? 'NEEDS_REVIEW' : 'INCONCLUSIVE',
    findings,
    findingsTruncated,
    occurrencesTruncated,
    scannedFiles,
    manifest,
    manifestError,
    warning: warnings.join(' '),
    ecosystem,
  }
}

export const registryLimits = Object.freeze({
  metadataBytes: MAX_METADATA_BYTES,
  artifactBytes: MAX_ARTIFACT_BYTES,
  expandedBytes: MAX_EXPANDED_BYTES,
})
