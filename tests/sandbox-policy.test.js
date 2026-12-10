import test from 'node:test'
import assert from 'node:assert/strict'
import {
  combineSandboxEvidence,
  determineSandboxEscalation,
} from '../src/services/sandbox-policy.js'

test('sandbox escalation is based on structured findings, not model uncertainty', () => {
  const clean = {
    checks: {
      registry: 'PASSED',
      version: 'PASSED',
      metadata: 'PASSED',
      osv: 'PASSED',
      staticInspection: 'PASSED',
    },
    staticInspection: { findings: [] },
    vulnerabilities: [],
  }
  assert.equal(determineSandboxEscalation(clean).recommended, false)

  const suspicious = {
    ...clean,
    staticInspection: { findings: [{ name: 'postinstall' }] },
    vulnerabilities: [{ id: 'GHSA-test' }],
  }
  const result = determineSandboxEscalation(suspicious)
  assert.deepEqual(result.reasons, [
    'SUSPICIOUS_INSTALL_SCRIPT',
    'ADVISORY_REACHABILITY',
  ])
  assert.equal(result.executionTriggered, false)

  const sourceFinding = determineSandboxEscalation({
    checks: {
      registry: 'PASSED',
      version: 'PASSED',
      metadata: 'PASSED',
      osv: 'PASSED',
      staticInspection: 'PASSED',
    },
    findings: [{ type: 'dynamic-code-evaluation' }],
  })
  assert.deepEqual(sourceFinding.reasons, ['SUSPICIOUS_SOURCE_CODE'])
})

test('sandbox evidence never erases a confirmed advisory or raises a safe verdict', () => {
  const original = {
    verdict: 'NEEDS_REVIEW',
    checks: { osv: 'NEEDS_REVIEW' },
    vulnerabilities: [{ id: 'GHSA-confirmed' }],
  }
  const merged = combineSandboxEvidence(original, {
    status: 'COMPLETED',
    suspiciousBehaviourObserved: false,
    affectedPathReached: false,
  })

  assert.deepEqual(merged.vulnerabilities, original.vulnerabilities)
  assert.equal(merged.advisoryStatus, 'CONFIRMED_AFFECTED')
  assert.equal(merged.exploitabilityAssessment, 'NOT_REPRODUCED')
  assert.equal(merged.sandboxAssessment, 'NO_SUSPICIOUS_BEHAVIOUR_OBSERVED')
  assert.equal(merged.verdict, 'NEEDS_REVIEW')
})
