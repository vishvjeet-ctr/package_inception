import test from 'node:test'
import assert from 'node:assert/strict'
import { isValidMcpBearerToken } from '../src/mcp/http-server.js'
import { registerMcpTools } from '../src/mcp/server.js'
import { createVerificationHistory } from '../src/routes/package.routes.js'

const token = 'slopsquat-test-token-12345678901234567890'

test('Streamable HTTP bearer authentication requires an exact bearer token', () => {
  assert.equal(isValidMcpBearerToken(`Bearer ${token}`, token), true)
  assert.equal(isValidMcpBearerToken(`Bearer ${token}x`, token), false)
  assert.equal(isValidMcpBearerToken(token, token), false)
  assert.equal(isValidMcpBearerToken(`bearer ${token}`, token), false)
})

test('MCP sandbox tools use the bounded manager-backed investigation contract', async () => {
  const registered = new Map()
  const history = createVerificationHistory()
  const server = {
    registerTool(name, config, handler) {
      registered.set(name, { config, handler })
    },
  }
  registerMcpTools(server, {
    verifier: async ({ packageName, version, ecosystem }) => ({
      package: packageName,
      version,
      ecosystem,
      verdict: 'NEEDS_REVIEW',
      checks: { registry: 'NEEDS_REVIEW' },
      evidence: [],
    }),
    inspector: async () => ({ package: 'example', verdict: 'NEEDS_REVIEW', checks: {} }),
    treeAnalyzer: async () => ({ reportType: 'dependency-tree', analysisStatus: 'NEEDS_REVIEW' }),
    sandboxInvestigator: async () => ({
      jobId: null,
      status: 'NOT_RUN',
      executionAttempted: false,
    }),
    history,
  })

  assert.deepEqual([...registered.keys()].sort(), [
    'analyze_dependency_tree',
    'get_security_report',
    'inspect_package',
    'investigate_in_sandbox',
    'propose_dependency_fix',
    'test_package_in_sandbox',
    'verify_dependencies_before_install',
    'verify_dependency',
  ])
  const sandboxResult = await registered.get('investigate_in_sandbox').handler({
    packageName: 'example',
    version: '1.0.0',
    ecosystem: 'npm',
    reason: 'EXPLICIT_ANALYST_REQUEST',
    testProfile: 'INSTALL_BEHAVIOUR',
  })
  assert.equal(sandboxResult.structuredContent.status, 'NOT_RUN')
  assert.equal(sandboxResult.structuredContent.executionAttempted, false)
  assert.equal(sandboxResult.structuredContent.reportIntegrity.verified, true)
  assert.equal(sandboxResult.structuredContent.jobId, null)
  assert.equal(registered.get('investigate_in_sandbox').config.inputSchema.version.safeParse('latest').success, false)

  const legacyAlias = registered.get('test_package_in_sandbox')
  assert.equal(legacyAlias.config.inputSchema.testProfile.safeParse('STATIC_INSPECTION').success, true)
  const aliasResult = await legacyAlias.handler({
    packageName: 'example',
    version: '1.0.0',
    ecosystem: 'npm',
    reason: 'SUSPICIOUS_SOURCE_CODE',
    testProfile: 'STATIC_INSPECTION',
  })
  assert.equal(aliasResult.structuredContent.status, 'NOT_RUN')
  assert.equal(aliasResult.structuredContent.reason, 'SUSPICIOUS_SOURCE_CODE')
  assert.equal(aliasResult.structuredContent.testProfile, 'STATIC_INSPECTION')
  history.close()
})

test('batch dependency verification allows installs only when every exact-version check is ALLOW', async () => {
  const registered = new Map()
  const history = createVerificationHistory()
  const sandboxRequests = []
  const server = {
    registerTool(name, config, handler) {
      registered.set(name, { config, handler })
    },
  }
  registerMcpTools(server, {
    verifier: async ({ packageName, version, ecosystem }) => ({
      package: packageName,
      version,
      ecosystem,
      verdict: packageName === 'review-me' ? 'NEEDS_REVIEW' : 'ALLOW',
      versionInfo: packageName === 'review-me'
        ? { exists: true, resolved: version }
        : undefined,
      checks: {},
    }),
    sandboxInvestigator: async (input) => {
      sandboxRequests.push(input)
      return {
        jobId: '0123456789abcdef0123456789abcdef',
        jobStatus: 'COMPLETED',
        report: { status: 'COMPLETED', findings: ['static finding'] },
      }
    },
    history,
  })

  const batchTool = registered.get('verify_dependencies_before_install')
  const dependencies = [
    { packageName: 'express', version: '5.0.0', ecosystem: 'npm' },
    { packageName: 'review-me', version: '1.2.3', ecosystem: 'pypi' },
  ]
  assert.equal(batchTool.config.inputSchema.dependencies.safeParse(dependencies).success, true)
  assert.equal(batchTool.config.inputSchema.dependencies.safeParse([
    { ...dependencies[0], version: '^5.0.0' },
  ]).success, false)

  const blocked = await batchTool.handler({ dependencies })
  assert.equal(blocked.structuredContent.installRecommendation, 'DO_NOT_INSTALL')
  assert.deepEqual(blocked.structuredContent.reports.map((report) => report.verdict), [
    'ALLOW',
    'NEEDS_REVIEW',
  ])
  assert.equal(blocked.structuredContent.reports[1].reviewPriority, 'URGENT')
  assert.equal(blocked.structuredContent.reports[1].automaticSandboxReview.status, 'COMPLETED')
  assert.equal(blocked.structuredContent.reports[1].automaticSandboxReview.testProfile, 'STATIC_INSPECTION')
  assert.equal(blocked.structuredContent.reports[0].automaticSandboxReview, undefined)
  assert.equal(sandboxRequests.length, 1)
  assert.equal(sandboxRequests[0].packageName, 'review-me')
  assert.equal(sandboxRequests[0].testProfile, 'STATIC_INSPECTION')
  assert.equal(blocked.structuredContent.reports.every((report) => report.reportIntegrity.verified), true)

  const allowed = await batchTool.handler({ dependencies: [dependencies[0]] })
  assert.equal(allowed.structuredContent.installRecommendation, 'INSTALL_EXACT_VERSIONS')
  assert.match(
    batchTool.config.description,
    /the calling agent performs any project changes/i,
  )
  history.close()
})
