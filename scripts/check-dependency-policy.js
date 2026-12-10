import { execFileSync } from 'node:child_process'
import { readFile } from 'node:fs/promises'

const baseSha = process.argv[2]
const apiUrl = process.env.SLOPSQUAT_API_URL ?? 'http://127.0.0.1:5000'
if (typeof baseSha !== 'string' || !/^[a-f0-9]{7,40}$/i.test(baseSha)) {
  throw new Error('Pass the pull request base commit SHA as the first argument.')
}

function readBaseFile(path) {
  try {
    return execFileSync('git', ['show', `${baseSha}:${path}`], { encoding: 'utf8' })
  } catch (error) {
    if (error.status === 128) return ''
    throw error
  }
}

async function readCurrentFile(path) {
  try {
    return await readFile(path, 'utf8')
  } catch (error) {
    if (error.code === 'ENOENT') return ''
    throw error
  }
}

const sources = {
  npmManifest: {
    base: readBaseFile('package.json'),
    current: await readCurrentFile('package.json'),
  },
  npmLockfile: {
    base: readBaseFile('package-lock.json'),
    current: await readCurrentFile('package-lock.json'),
  },
  pypiRequirements: {
    base: readBaseFile('requirements.txt'),
    current: await readCurrentFile('requirements.txt'),
  },
}
const requestBytes = Buffer.byteLength(JSON.stringify({ sources }))
if (requestBytes > 3_000_000) {
  throw new Error('Dependency manifest/lockfile input exceeds the 3 MB policy-check limit.')
}

const response = await fetch(`${apiUrl.replace(/\/+$/, '')}/api/packages/policy-check`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', accept: 'application/json' },
  body: JSON.stringify({ sources }),
  signal: AbortSignal.timeout(15 * 60 * 1000),
})
let report
try {
  report = await response.json()
} catch {
  throw new Error('The Docker verification service returned invalid policy-check JSON.')
}
if (!response.ok) {
  throw new Error(`The Docker verification service rejected the policy check (HTTP ${response.status}).`)
}
if (!['PASSED', 'NO_CHANGES'].includes(report.policyStatus)) {
  const failed = (report.results ?? [])
    .filter(({ verdict }) => verdict !== 'ALLOW')
    .map(({ ecosystem, packageName, version, verdict }) =>
      `${ecosystem}:${packageName}@${version}=${verdict}`)
  throw new Error(`Dependency policy failed: ${failed.join(', ') || report.recommendation}`)
}

console.info(
  report.policyStatus === 'NO_CHANGES'
    ? 'No new or changed pinned npm/PyPI dependencies were found.'
    : `The Docker worker verified ${report.checkedCount} changed package version(s). Report: ${report.reportId}`,
)
