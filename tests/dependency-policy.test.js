import test from 'node:test'
import assert from 'node:assert/strict'
import { createDependencyPolicyChecker } from '../verification-worker/src/dependency-policy-checker.js'

function packageLock(expressVersion, acceptsVersion) {
  return JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { express: '^5.0.0' } },
      'node_modules/express': { version: expressVersion, integrity: 'sha512-express' },
      'node_modules/express/node_modules/accepts': {
        version: acceptsVersion,
        integrity: 'sha512-accepts',
      },
    },
  })
}

test('dependency policy diffs lockfiles inside the worker and verifies changed exact versions', async () => {
  const calls = []
  const checker = createDependencyPolicyChecker({
    verifier: async (dependency) => {
      calls.push(dependency)
      return {
        package: dependency.packageName,
        version: dependency.version,
        ecosystem: dependency.ecosystem,
        verdict: 'ALLOW',
        riskLevel: 'LOW',
        checks: { registry: 'PASSED', osv: 'PASSED' },
        evidence: [],
        warnings: [],
      }
    },
  })
  const report = await checker({
    sources: {
      npmManifest: {
        base: JSON.stringify({ dependencies: { express: '^5.0.0' } }),
        current: JSON.stringify({ dependencies: { express: '^5.0.1' } }),
      },
      npmLockfile: {
        base: packageLock('5.0.0', '2.0.0'),
        current: packageLock('5.0.1', '2.1.0'),
      },
      pypiRequirements: { base: '', current: '' },
    },
  })

  assert.equal(report.policyStatus, 'PASSED')
  assert.equal(report.checkedCount, 2)
  assert.deepEqual(calls.map(({ packageName, version }) => `${packageName}@${version}`).sort(), [
    'accepts@2.1.0',
    'express@5.0.1',
  ])
})

test('dependency policy fails closed for unpinned PyPI input and non-ALLOW reports', async () => {
  const checker = createDependencyPolicyChecker({
    verifier: async () => ({
      verdict: 'NEEDS_REVIEW',
      checks: { osv: 'NEEDS_REVIEW' },
      warnings: ['Advisories could not be checked.'],
    }),
  })

  await assert.rejects(checker({
    sources: {
      npmManifest: { base: '', current: '' },
      npmLockfile: { base: '', current: '' },
      pypiRequirements: { base: '', current: 'requests>=2.0' },
    },
  }), /must pin a package with ==version/)

  const report = await checker({
    sources: {
      npmManifest: { base: '', current: '' },
      npmLockfile: { base: '', current: packageLock('5.0.0', '2.0.0') },
      pypiRequirements: { base: '', current: '' },
    },
  })
  assert.equal(report.policyStatus, 'FAILED')
  assert.equal(report.verdict, 'NEEDS_REVIEW')
})

test('dependency policy requires recorded integrity hashes for changed packages', async () => {
  const checker = createDependencyPolicyChecker({
    verifier: async () => ({
      verdict: 'ALLOW',
      checks: { registry: 'PASSED', osv: 'PASSED' },
      warnings: [],
    }),
  })
  const source = (requirements) => ({
    sources: {
      npmManifest: { base: '', current: '' },
      npmLockfile: { base: '', current: '' },
      pypiRequirements: { base: '', current: requirements },
    },
  })

  const unhashed = await checker(source('requests==2.32.0'))
  assert.equal(unhashed.policyStatus, 'FAILED')
  assert.equal(unhashed.verdict, 'NEEDS_REVIEW')
  assert.equal(unhashed.results[0].checks.lockfileIntegrity, 'NEEDS_REVIEW')

  const hashed = await checker(source(`requests==2.32.0 --hash=sha256:${'a'.repeat(64)}`))
  assert.equal(hashed.policyStatus, 'PASSED')
  assert.equal(hashed.verdict, 'ALLOW')
})
