import test from 'node:test'
import assert from 'node:assert/strict'
import {
  createSandboxVerificationEvidence,
  createSandboxManagerClient,
  investigateSandbox,
  waitForSandboxJob,
} from '../src/services/sandbox-manager-client.js'

test('sandbox manager health distinguishes an unavailable optional service', async () => {
  const available = createSandboxManagerClient({
    managerUrl: 'http://sandbox-manager:7003/',
    token: 'test-manager-token',
    fetchImpl: async (url, options) => {
      assert.equal(url, 'http://sandbox-manager:7003/health')
      assert.equal(options.headers.authorization, undefined)
      return new Response(JSON.stringify({ status: 'ok' }))
    },
  })
  assert.deepEqual(await available.health(), { status: 'available' })

  const unavailable = createSandboxManagerClient({
    managerUrl: 'http://sandbox-manager:7003',
    token: 'test-manager-token',
    fetchImpl: async () => { throw new Error('connection refused') },
  })
  assert.deepEqual(await unavailable.health(), {
    status: 'unavailable',
    message: 'Sandbox manager is unavailable or timed out.',
  })
})

test('sandbox manager client sends authenticated bounded job requests', async () => {
  const calls = []
  const client = createSandboxManagerClient({
    managerUrl: 'http://sandbox-manager:7003/',
    token: 'test-manager-token',
    fetchImpl: async (url, options) => {
      calls.push({ url, options })
      return new Response(JSON.stringify({ jobId: '4c68022602614cd797f9630ebaa43345', status: 'QUEUED' }), {
        status: 202,
      })

      test('sandbox evidence is size-bounded while retaining advisory IDs and affected ranges', () => {
        const original = {
          package: 'example',
          ecosystem: 'npm',
          verdict: 'NEEDS_REVIEW',
          checks: { osv: 'NEEDS_REVIEW' },
          vulnerabilities: [{
            id: 'GHSA-example',
            summary: 'x'.repeat(5000),
            details: 'Do not forward unrestricted advisory details '.repeat(300),
            affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0', fixed: '2.0.0' }] }],
            fixedVersions: ['2.0.0'],
          }],
        }
        const evidence = createSandboxVerificationEvidence(original, {
          packageName: 'example',
          ecosystem: 'npm',
        }, '1.0.0')
        assert.ok(Buffer.byteLength(JSON.stringify(evidence)) <= 10 * 1024)
        assert.equal(evidence.vulnerabilities[0].id, 'GHSA-example')
        assert.deepEqual(evidence.vulnerabilities[0].affectedRanges[0].events[0], {
          introduced: '0',
          fixed: '2.0.0',
          last_affected: null,
          limit: null,
        })
        assert.equal('details' in evidence.vulnerabilities[0], false)
      })
    },
  })

  await client.createJob({ packageName: 'express', version: '5.1.0', ecosystem: 'npm' })
  assert.equal(calls[0].url, 'http://sandbox-manager:7003/jobs')
  assert.equal(calls[0].options.headers.authorization, 'Bearer test-manager-token')
  assert.equal(calls[0].options.method, 'POST')
})

test('sandbox investigation preserves original advisory findings after a clean observation', async () => {
  const verification = {
    package: 'example',
    version: '1.0.0',
    ecosystem: 'npm',
    verdict: 'NEEDS_REVIEW',
    checks: { osv: 'NEEDS_REVIEW' },
    vulnerabilities: [{ id: 'GHSA-confirmed' }],
  }
  let submittedInput
  const report = await investigateSandbox({
    packageName: 'example',
    version: '1.0.0',
    ecosystem: 'npm',
    reason: 'ADVISORY_REACHABILITY',
    testProfile: 'ADVISORY_REACHABILITY',
  }, {
    verifier: async () => verification,
    managerClient: {
      async createJob() {
        submittedInput = arguments[0]
        return { jobId: '4c68022602614cd797f9630ebaa43345', status: 'COMPLETED' }
      },
      async getJob() {
        throw new Error('A terminal job should not be polled.')
      },
      async getReport() {
        return {
          status: 'COMPLETED',
          suspiciousBehaviourObserved: false,
          affectedPathReached: false,
        }
      },
      async cancelJob() {
        throw new Error('A completed job should not be cancelled.')
      },
    },
  })

  assert.equal(report.jobId, '4c68022602614cd797f9630ebaa43345')
  assert.equal(submittedInput.profile, 'ADVISORY_REACHABILITY')
  assert.equal('testProfile' in submittedInput, false)
  assert.equal(submittedInput.verificationReport.version, '1.0.0')
  assert.deepEqual(report.vulnerabilities, verification.vulnerabilities)
  assert.equal(report.advisoryStatus, 'CONFIRMED_AFFECTED')
  assert.equal(report.exploitabilityAssessment, 'NOT_REPRODUCED')
  assert.equal(report.verdict, 'NEEDS_REVIEW')
})

test('sandbox wait timeout requests cancellation and reports cancellation failure', async () => {
  let cancelled = false
  const job = await waitForSandboxJob({
    async cancelJob() {
      cancelled = true
      throw new Error('manager unavailable')
    },
  }, {
    jobId: '4c68022602614cd797f9630ebaa43345',
    status: 'QUEUED',
  }, { maxWaitMs: 0 })

  assert.equal(cancelled, true)
  assert.equal(job.status, 'TIMED_OUT')
  assert.match(job.warning, /cancellation failed/)
})
