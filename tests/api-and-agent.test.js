import test from 'node:test'
import assert from 'node:assert/strict'
import { finalChatResponse } from '../src/services/chat-response.js'
import { createVerificationWorkerClient } from '../src/services/verification-worker-client.js'
import { createConfiguredAgent } from '../src/agent/create-agent.js'
import { registerVerificationTool } from '../src/mcp/server.js'
import {
  createPackageHistoryHandler,
  createPackageVerifyHandler,
  createVerificationHistory,
} from '../src/routes/package.routes.js'

test('direct API handlers validate input and keep verification history in memory', async () => {
  const report = {
    package: 'express',
    ecosystem: 'npm',
    version: 'latest',
    verdict: 'ALLOW',
    checks: {},
    evidence: [],
    warnings: [],
    recommendation: 'No blocking issue was discovered.',
  }
  const history = createVerificationHistory()
  const handler = createPackageVerifyHandler({
    verifyPackage: async (input) => {
      if (input.ecosystem !== 'npm') {
        const error = new Error('ecosystem must be npm or pypi')
        error.status = 400
        throw error
      }
      return report
    },
    history,
  })
  const invoke = async (body) => {
    const response = {
      statusCode: 200,
      status(statusCode) {
        this.statusCode = statusCode
        return this
      },
      json(value) {
        this.body = value
        return this
      },
    }
    await handler({ body }, response, (error) => { throw error })
    return response
  }

  const invalid = await invoke({ packageName: 'express', ecosystem: 'unknown' })
  assert.equal(invalid.statusCode, 400)

  const verified = await invoke({ packageName: 'express', ecosystem: 'npm' })
  assert.equal(verified.statusCode, 200)
  assert.deepEqual(
    Object.fromEntries(Object.keys(report).map((key) => [key, verified.body[key]])),
    report,
  )
  assert.equal(verified.body.reportIntegrity.verified, true)

  const historyResponse = {
    json(value) {
      this.body = value
      return this
    },
  }
  createPackageHistoryHandler({ history })({
    params: { ecosystem: 'npm', name: 'express' },
  }, historyResponse)
  assert.equal(historyResponse.body.history.length, 1)
})

test('API worker client forwards requests and preserves structured worker errors', async () => {
  let received
  const client = createVerificationWorkerClient({
    workerUrl: 'http://verification-worker:7001/',
    fetchImpl: async (url, options) => {
      received = { url, body: JSON.parse(options.body) }
      return new Response(JSON.stringify({
        package: 'express',
        version: 'latest',
        ecosystem: 'npm',
        verdict: 'NEEDS_REVIEW',
        checks: {},
      }))
    },
  })

  const report = await client({ packageName: 'express', ecosystem: 'npm' })
  assert.equal(received.url, 'http://verification-worker:7001/verify')
  assert.equal(received.body.packageName, 'express')
  assert.equal(report.verdict, 'NEEDS_REVIEW')

  const invalidClient = createVerificationWorkerClient({
    fetchImpl: async () => new Response(JSON.stringify({
      error: 'Invalid package name.',
      details: ['packageName is invalid'],
    }), { status: 400 }),
  })
  await assert.rejects(invalidClient({ packageName: 'bad name', ecosystem: 'npm' }), (error) =>
    error.status === 400 && error.details[0] === 'packageName is invalid',
  )
})

test('chat response ignores unsupported LLM security claims', () => {
  const report = {
    package: 'express',
    ecosystem: 'npm',
    version: 'latest',
    verdict: 'ALLOW',
    recommendation: 'No blocking issue was discovered by completed checks.',
    evidence: [{ detail: 'No applicable OSV advisory was returned.' }],
    warnings: [],
    checks: { registry: 'PASSED', osv: 'PASSED' },
  }
  const response = finalChatResponse([
    {
      type: 'tool',
      name: 'verify_package',
      content: JSON.stringify(report),
    },
    {
      type: 'ai',
      content: 'This package is definitely infected with ransomware.',
    },
  ], 'Verify express.')

  assert.equal(response.verification.verdict, 'ALLOW')
  assert.match(response.answer, /No blocking issue/)
  assert.doesNotMatch(response.answer, /ransomware|infected/i)
})

test('LangChain agent constructs with the worker-backed verification tool', () => {
  const agent = createConfiguredAgent('test-key-not-used-for-network')
  assert.equal(typeof agent.invoke, 'function')
})

test('MCP registers verify_dependency and returns structured verifier output', async () => {
  let registered
  let sandboxRequest
  const server = {
    registerTool(name, config, handler) {
      registered = { name, config, handler }
    },
  }
  const expected = {
    package: 'express',
    version: '4.21.2',
    verdict: 'NEEDS_REVIEW',
    versionInfo: { exists: true, resolved: '4.21.2' },
    checks: {},
  }
  registerVerificationTool(
    server,
    async () => expected,
    undefined,
    async (input) => {
      sandboxRequest = input
      return {
        jobId: '0123456789abcdef0123456789abcdef',
        jobStatus: 'COMPLETED',
        report: { status: 'COMPLETED', findings: ['install script metadata found'] },
      }
    },
  )
  assert.equal(registered.name, 'verify_dependency')

  const result = await registered.handler({
    packageName: 'express',
    version: '4.21.2',
    ecosystem: 'npm',
  })
  assert.deepEqual(result.structuredContent, {
    ...expected,
    sandboxEscalation: {
      recommended: false,
      reasons: [],
      executionTriggered: false,
      limitations: [
        'This deterministic recommendation does not start dynamic execution.',
        'Static inspection may be automatically escalated by the MCP verification tool; dynamic execution requires an explicit request.',
      ],
    },
    reviewPriority: 'URGENT',
    automaticSandboxReview: {
      testProfile: 'STATIC_INSPECTION',
      status: 'COMPLETED',
      jobId: '0123456789abcdef0123456789abcdef',
      reportId: null,
      report: { status: 'COMPLETED', findings: ['install script metadata found'] },
    },
  })
  assert.equal(sandboxRequest.version, '4.21.2')
  assert.equal(sandboxRequest.reason, 'INCOMPLETE_EVIDENCE')
  assert.equal(sandboxRequest.testProfile, 'STATIC_INSPECTION')
  assert.equal(JSON.parse(result.content[0].text).verdict, 'NEEDS_REVIEW')
})
