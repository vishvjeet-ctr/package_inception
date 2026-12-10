import test from 'node:test'
import assert from 'node:assert/strict'
import express from 'express'
import { createSandboxRouter } from '../src/routes/sandbox.routes.js'
import { createRateLimiter } from '../src/utils/rate-limit.js'

test('sandbox API exposes bounded job, report, and cancellation routes', async () => {
  const calls = []
  const managerClient = {
    async createJob(input) {
      calls.push(['create', input])
      return { jobId: '4c68022602614cd797f9630ebaa43345', status: 'QUEUED' }
    },
    async getJob(jobId) {
      calls.push(['get', jobId])
      return { jobId, status: 'RUNNING' }
    },
    async getReport(jobId) {
      calls.push(['report', jobId])
      return { jobId, sandboxAssessment: 'INCONCLUSIVE' }
    },
    async cancelJob(jobId) {
      calls.push(['cancel', jobId])
      return { jobId, status: 'CANCELLED' }
    },
  }
  const app = express()
  app.use(express.json())
  app.use('/api/sandbox', createSandboxRouter({
    managerClient,
    limiter: createRateLimiter({ windowMs: 60_000, max: 10 }),
    verifier: async ({ packageName, version, ecosystem }) => ({
      package: packageName,
      version,
      ecosystem,
      verdict: 'NEEDS_REVIEW',
      versionInfo: { resolved: version },
      checks: { osv: 'PASSED' },
      vulnerabilities: [],
    }),
  }))
  const server = app.listen(0, '127.0.0.1')
  try {
    await new Promise((resolve) => server.once('listening', resolve))
    const url = `http://127.0.0.1:${server.address().port}/api/sandbox/jobs`
    const created = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        packageName: 'express',
        version: '5.1.0',
        ecosystem: 'npm',
        reason: 'EXPLICIT_ANALYST_REQUEST',
        testProfile: 'IMPORT_SMOKE_TEST',
        command: 'must not be forwarded',
      }),
    })
    assert.equal(created.status, 202)
    const { jobId } = await created.json()
    assert.equal(calls[0][1].verificationReport.version, '5.1.0')
    assert.equal(calls[0][1].profile, 'IMPORT_SMOKE_TEST')
    assert.equal('testProfile' in calls[0][1], false)
    assert.equal('command' in calls[0][1], false)

    assert.equal((await fetch(`${url}/${jobId}`)).status, 200)
    assert.equal((await fetch(`${url}/${jobId}/report`)).status, 200)
    assert.equal((await fetch(`${url}/${jobId}/cancel`, { method: 'POST' })).status, 200)
    assert.deepEqual(calls.map(([operation]) => operation), ['create', 'get', 'report', 'cancel'])
  } finally {
    await new Promise((resolve, reject) =>
      server.close((error) => error ? reject(error) : resolve()),
    )
  }
})
