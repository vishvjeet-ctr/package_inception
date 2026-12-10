import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { env } from './config/env.js'
import { validatePackageInput } from './package-verifier.js'
import { inspectPackageArchive } from './archive-inspector.js'

function timeoutReport(input) {
  return {
    package: input.packageName,
    version: input.version ?? 'latest',
    ecosystem: input.ecosystem,
    verdict: 'NEEDS_REVIEW',
    riskLevel: 'MEDIUM',
    checks: {
      registry: 'NEEDS_REVIEW',
      archiveIntegrity: 'NEEDS_REVIEW',
      archiveExtraction: 'NEEDS_REVIEW',
      staticInspection: 'NEEDS_REVIEW',
    },
    archive: null,
    findings: [],
    warnings: ['Archive inspection exceeded its configured deadline.'],
    limitations: ['Package execution was not attempted.'],
    evidence: [],
    recommendation: 'Retry the inspection or review the package source manually.',
  }
}

export async function runArchiveInspectionJob(input, {
  inspector = inspectPackageArchive,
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
  if (typeof inspector !== 'function') throw new TypeError('An archive inspector must be provided.')

  await mkdir(tmpRoot, { recursive: true })
  const jobDirectory = await mkdtemp(join(tmpRoot, 'slopsquat-inspect-'))
  const jobInput = {
    packageName: input.packageName.trim(),
    version: input.version?.trim() || 'latest',
    ecosystem: input.ecosystem,
  }
  const controller = new AbortController()
  let timeoutHandle
  let timedOut = false
  try {
    await writeFile(join(jobDirectory, 'request.json'), JSON.stringify(jobInput), { flag: 'wx' })
    timeoutHandle = setTimeout(() => {
      timedOut = true
      controller.abort(new Error('Archive inspection deadline exceeded.'))
    }, timeoutMs)
    const report = await inspector(jobInput, {
      jobDirectory,
      signal: controller.signal,
    })
    return timedOut ? timeoutReport(jobInput) : report
  } finally {
    clearTimeout(timeoutHandle)
    controller.abort()
    await rm(jobDirectory, { recursive: true, force: true })
  }
}
