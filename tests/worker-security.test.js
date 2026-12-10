import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readdir, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { runVerificationJob } from '../verification-worker/src/job-runner.js'
import { isApprovedConnectTarget } from '../egress-proxy/src/allowlist.js'

test('verification job times out as NEEDS_REVIEW and removes its temporary directory', async () => {
  const parent = await mkdtemp(join(tmpdir(), 'slopsquat-test-'))
  try {
    const report = await runVerificationJob({
      packageName: 'express',
      ecosystem: 'npm',
    }, {
      tmpRoot: parent,
      timeoutMs: 20,
      verifier: () => new Promise(() => {}),
    })

    assert.equal(report.verdict, 'NEEDS_REVIEW')
    assert.match(report.warnings[0], /timeout/i)
    assert.deepEqual(await readdir(parent), [])
  } finally {
    await rm(parent, { recursive: true, force: true })
  }
})

test('worker egress allowlist permits only approved HTTPS package intelligence hosts', () => {
  assert.equal(isApprovedConnectTarget('registry.npmjs.org:443'), true)
  assert.equal(isApprovedConnectTarget('files.pythonhosted.org:443'), true)
  assert.equal(isApprovedConnectTarget('api.osv.dev:443'), true)
  assert.equal(isApprovedConnectTarget('example.com:443'), false)
  assert.equal(isApprovedConnectTarget('registry.npmjs.org:80'), false)
  assert.equal(isApprovedConnectTarget('registry.npmjs.org:443junk'), false)
  assert.equal(isApprovedConnectTarget('registry.npmjs.org.evil.example:443'), false)
})

test('worker deadline and report preserve timeout as a review outcome', async () => {
  const report = await runVerificationJob({
    packageName: 'requests',
    ecosystem: 'pypi',
  }, {
    timeoutMs: 10,
    verifier: () => new Promise(() => {}),
  })
  assert.equal(report.ecosystem, 'pypi')
  assert.equal(report.checks.registry, 'NEEDS_REVIEW')
  assert.notEqual(report.verdict, 'ALLOW')
})
