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
