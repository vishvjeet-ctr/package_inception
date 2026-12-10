import test from 'node:test'
import assert from 'node:assert/strict'
import {
  PROFILES,
  validateJobInput,
  validateManagerToken,
  readManagerConfig,
} from '../policy.js'
import { SandboxManager, executeSandboxJob } from '../service.js'
import { managerConfig, validInput, waitFor } from './helpers.js'

test('job input requires an exact package version and rejects arbitrary command fields', () => {
  assert.deepEqual(validateJobInput(validInput()), [])
  assert.ok(validateJobInput(validInput({ version: 'latest' })).length)
  assert.ok(validateJobInput(validInput({ version: '^1.2.3' })).length)
  assert.ok(validateJobInput(validInput({ profile: 'RUN_COMMAND' })).length)
  assert.ok(validateJobInput(validInput({ reason: 'model is uncertain' })).length)
  assert.ok(validateJobInput(validInput({ command: 'echo unsafe' })).some((value) => value.includes('Unexpected field')))
  assert.deepEqual(PROFILES, ['STATIC_INSPECTION', 'INSTALL_BEHAVIOUR', 'IMPORT_SMOKE_TEST'])
})

test('verification reports are bounded and must match the requested package identity', () => {
  const report = {
    package: 'example-package',
    ecosystem: 'npm',
    version: '1.2.3',
    verdict: 'NEEDS_REVIEW',
    advisoryStatus: 'CONFIRMED_AFFECTED',
    vulnerabilities: [{ id: 'GHSA-example' }],
  }
  assert.deepEqual(validateJobInput(validInput({ verificationReport: report })), [])
  assert.ok(validateJobInput(validInput({
    verificationReport: { ...report, version: '1.2.4' },
  })).some((value) => value.includes('must match')))
  assert.ok(validateJobInput(validInput({
    verificationReport: { ...report, vulnerabilities: Array(101).fill({ id: 'CVE-example' }) },
  })).length > 0)
})

test('PyPI execution profile is explicitly not available, rather than represented as successful', async () => {
  const manager = new SandboxManager({
    config: managerConfig(),
    registry: { httpsProxy: '' },
  })
  const accepted = manager.submit(validInput({
    packageName: 'requests',
    ecosystem: 'pypi',
    version: '2.32.0',
    profile: 'IMPORT_SMOKE_TEST',
  }))
  const job = await waitFor(() => {
    const value = manager.get(accepted.jobId)
    return value?.status === 'COMPLETED' ? value : null
  })
  assert.equal(job.reportAvailable, true)
  assert.equal(manager.getReport(accepted.jobId).status, 'NOT_AVAILABLE')
  assert.equal(manager.getReport(accepted.jobId).verdict, 'NEEDS_REVIEW')

  const unsupported = manager.submit(validInput({ profile: 'COMPATIBILITY_TEST' }))
  const unsupportedJob = await waitFor(() => {
    const value = manager.get(unsupported.jobId)
    return value?.status === 'COMPLETED' ? value : null
  })
  assert.equal(unsupportedJob.reportAvailable, true)
  assert.equal(manager.getReport(unsupported.jobId).status, 'NOT_AVAILABLE')
})

test('manager token and resource configuration reject unsafe or unbounded values', () => {
  assert.throws(() => validateManagerToken('short'))
  assert.equal(validateManagerToken('a'.repeat(40)), 'a'.repeat(40))
  assert.throws(() => readManagerConfig({ SANDBOX_MANAGER_MAX_QUEUE: '1000000' }))
  assert.throws(() => readManagerConfig({ SANDBOX_MANAGER_CONCURRENCY: '0' }))
})

test('direct execution with no proxy reports unavailable without making registry requests', async () => {
  let fetchCalled = false
  const report = await executeSandboxJob(validInput(), {
    jobId: 'a'.repeat(32),
    signal: new AbortController().signal,
    setArtifact() {},
    setContainerId() {},
  }, {
    registry: { httpsProxy: '', fetchArtifact: async () => { fetchCalled = true } },
    engine: null,
    image: '',
    config: managerConfig(),
  })
  assert.equal(fetchCalled, false)
  assert.equal(report.status, 'NOT_AVAILABLE')
})
