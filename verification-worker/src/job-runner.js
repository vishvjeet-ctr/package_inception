import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { env } from './config/env.js'
import { calculateVerdict } from './evidence-engine.js'
import { validatePackageInput } from './package-verifier.js'

function timeoutReport({ packageName, version = 'latest', ecosystem }) {
  const report = {
    package: packageName,
    version,
    ecosystem,
    verdict: 'NEEDS_REVIEW',
    riskLevel: 'MEDIUM',
    checks: {
      registry: 'NEEDS_REVIEW',
      version: 'NEEDS_REVIEW',
      metadata: 'NEEDS_REVIEW',
      typosquatting: 'NEEDS_REVIEW',
      osv: 'NEEDS_REVIEW',
      repository: 'NEEDS_REVIEW',
      staticInspection: 'NEEDS_REVIEW',
    },
    registry: { exists: null, status: 'NOT_CHECKED' },
    versionInfo: null,
    metadata: null,
    typosquatting: { matches: [] },
    vulnerabilities: [],
    staticInspection: { status: 'NEEDS_REVIEW', findings: [] },
    repository: { status: 'NEEDS_REVIEW', verified: false },
    evidence: [{ check: 'worker', detail: 'The verification job exceeded its configured deadline.' }],
    warnings: ['Essential verification checks did not complete before the worker timeout.'],
    limitations: [
      'No package archive was downloaded, extracted, installed, or executed.',
      'An ALLOW verdict is not a guarantee of safety.',
    ],
    recommendation: 'Do not adopt this package based on an incomplete verification; retry or review manually.',
  }
  return { ...report, ...calculateVerdict(report) }
}

export async function runVerificationJob(input, {
  verifier,
  tmpRoot = tmpdir(),
  timeoutMs = env.jobTimeoutMs,
} = {}) {
  const errors = validatePackageInput(input)
  if (errors.length) {
    const error = new TypeError(errors.join(' '))
    error.status = 400
    error.details = errors
    throw error
  }
  if (typeof verifier !== 'function') {
    throw new TypeError('A package verifier must be provided.')
  }

  await mkdir(tmpRoot, { recursive: true })
  const jobDirectory = await mkdtemp(join(tmpRoot, 'slopsquat-job-'))
  const jobInput = {
    packageName: input.packageName,
    version: input.version ?? 'latest',
    ecosystem: input.ecosystem,
  }
  const controller = new AbortController()
  let timeoutHandle

  try {
    await writeFile(join(jobDirectory, 'request.json'), JSON.stringify(jobInput), { flag: 'wx' })
    const timeout = new Promise((resolve) => {
      timeoutHandle = setTimeout(() => {
        controller.abort(new Error('Verification worker deadline exceeded.'))
        resolve({ timedOut: true })
      }, timeoutMs)
    })
    const result = await Promise.race([
      Promise.resolve()
        .then(() => verifier(jobInput, { signal: controller.signal }))
        .then((report) => ({ report })),
      timeout,
    ])
    return result.timedOut ? timeoutReport(jobInput) : result.report
  } finally {
    clearTimeout(timeoutHandle)
    controller.abort()
    await rm(jobDirectory, { recursive: true, force: true })
  }
}
