import test from 'node:test'
import assert from 'node:assert/strict'
import { createApp } from '../src/server.js'
import { createVerificationHistory } from '../src/routes/package.routes.js'

test('dashboard APIs persist dependency analysis and list report integrity metadata', async (context) => {
  const history = createVerificationHistory()
  const app = createApp({
    agent: null,
    history,
    verifier: async () => ({}),
    policyChecker: async () => ({}),
    dependencyAnalyzer: async ({ ecosystem }) => ({
      reportType: 'dependency-tree',
      ecosystem,
      analysisStatus: 'NEEDS_REVIEW',
      dependencyCount: 1,
      directDependencyCount: 1,
      transitiveDependencyCount: 0,
      dependencies: [{ name: 'example', version: '1.0.0', direct: true, advisories: [] }],
      checks: { lockfile: 'PASSED', osv: 'NEEDS_REVIEW' },
      warnings: ['Freshness data was incomplete.'],
    }),
    sandboxManager: {
      listJobs: async () => ({ jobs: [], total: 0 }),
      createJob: async () => ({}),
      getJob: async () => ({}),
      getReport: async () => ({}),
      cancelJob: async () => ({}),
    },
  })
  const server = app.listen(0, '127.0.0.1')
  context.after(async () => {
    history.close()
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve())
    })
  })
  await new Promise((resolve) => server.once('listening', resolve))
  const base = `http://127.0.0.1:${server.address().port}`

  const analysisResponse = await fetch(`${base}/api/packages/dependency-tree`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      ecosystem: 'npm',
      format: 'npm-package-lock',
      lockfile: '{"lockfileVersion":3}',
    }),
  })
  assert.equal(analysisResponse.status, 200)
  const analysis = await analysisResponse.json()
  assert.equal(analysis.analysisStatus, 'NEEDS_REVIEW')
  assert.equal(analysis.reportIntegrity.verified, true)

  const reportsResponse = await fetch(`${base}/api/packages/reports?limit=1`)
  assert.equal(reportsResponse.status, 200)
  const reports = await reportsResponse.json()
  assert.equal(reports.total, 1)
  assert.equal(reports.reports[0].reportId, analysis.reportId)
  assert.equal(reports.reports[0].reportIntegrity.verified, true)

  const invalidList = await fetch(`${base}/api/packages/reports?limit=1000`)
  assert.equal(invalidList.status, 400)
})

test('dashboard sandbox job listing uses the API manager client', async (context) => {
  const history = createVerificationHistory()
  let listCalls = 0
  const app = createApp({
    agent: null,
    history,
    verifier: async () => ({}),
    policyChecker: async () => ({}),
    dependencyAnalyzer: async () => ({}),
    sandboxManager: {
      listJobs: async () => {
        listCalls += 1
        return { jobs: [{ jobId: 'a'.repeat(32), status: 'COMPLETED' }], total: 1 }
      },
      createJob: async () => ({}),
      getJob: async () => ({}),
      getReport: async () => ({}),
      cancelJob: async () => ({}),
    },
  })
  const server = app.listen(0, '127.0.0.1')
  context.after(async () => {
    history.close()
    await new Promise((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve())
    })
  })
  await new Promise((resolve) => server.once('listening', resolve))

  const response = await fetch(`http://127.0.0.1:${server.address().port}/api/sandbox/jobs`)
  assert.equal(response.status, 200)
  assert.deepEqual(await response.json(), {
    jobs: [{ jobId: 'a'.repeat(32), status: 'COMPLETED' }],
    total: 1,
  })
  assert.equal(listCalls, 1)
})
