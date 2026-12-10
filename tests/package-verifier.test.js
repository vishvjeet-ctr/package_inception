import test from 'node:test'
import assert from 'node:assert/strict'
import { createMockFetch, npmMetadata, pypiMetadata, verifierFor } from './fixtures.js'

test('allows an established npm package only after the configured checks pass', async () => {
  const { fetchImpl } = createMockFetch()
  const report = await verifierFor(fetchImpl)({
    packageName: 'express',
    version: 'latest',
    ecosystem: 'npm',
  })

  assert.equal(report.verdict, 'ALLOW')
  assert.equal(report.versionInfo.resolved, '5.1.0')
  assert.equal(report.checks.osv, 'PASSED')
  assert.equal(report.checks.repository, 'PASSED')
  assert.match(report.recommendation, /not a guarantee of safety/i)
})

test('verifies an established PyPI package through the PyPI adapter', async () => {
  const pythonMetadata = {
    ...pypiMetadata,
    info: { ...pypiMetadata.info, name: 'requests' },
  }
  const { fetchImpl } = createMockFetch({
    pypi: pythonMetadata,
    githubReleaseTag: 'v2.0.0',
  })
  const report = await verifierFor(fetchImpl)({
    packageName: 'requests',
    ecosystem: 'pypi',
  })

  assert.equal(report.registry.exists, true)
  assert.equal(report.versionInfo.resolved, '2.0.0')
  assert.equal(report.verdict, 'ALLOW')
})

test('blocks a package absent from its official registry', async () => {
  const { fetchImpl } = createMockFetch({ npm: null })
  const report = await verifierFor(fetchImpl)({
    packageName: 'missing-package-example',
    ecosystem: 'npm',
  })

  assert.equal(report.verdict, 'BLOCK')
  assert.equal(report.registry.status, 'NOT_FOUND')
  assert.equal(report.checks.osv, 'NOT_RUN')
})

test('reports applicable OSV advisories with evidence and requires review', async () => {
  const { fetchImpl } = createMockFetch({
    osv: {
      vulns: [{
        id: 'GHSA-example-1234',
        summary: 'Example vulnerability',
        database_specific: { severity: 'HIGH' },
        affected: [{
          package: { name: 'express', ecosystem: 'npm' },
          ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '5.1.0' }] }],
        }],
        references: [{ url: 'https://osv.dev/vulnerability/GHSA-example-1234' }],
      }],
    },
  })
  const report = await verifierFor(fetchImpl)({
    packageName: 'express',
    ecosystem: 'npm',
  })

  assert.equal(report.verdict, 'NEEDS_REVIEW')
  assert.equal(report.vulnerabilities[0].id, 'GHSA-example-1234')
  assert.deepEqual(report.vulnerabilities[0].fixedVersions, ['5.1.0'])
  assert.equal(report.checks.osv, 'NEEDS_REVIEW')
})

test('does not automatically block a package based only on name similarity', async () => {
  const lookalike = {
    ...npmMetadata,
    name: 'expres',
    repository: null,
  }
  const { fetchImpl } = createMockFetch({ npm: lookalike })
  const report = await verifierFor(fetchImpl)({
    packageName: 'expres',
    ecosystem: 'npm',
  })

  assert.equal(report.verdict, 'NEEDS_REVIEW')
  assert.equal(report.checks.typosquatting, 'NEEDS_REVIEW')
  assert.equal(report.typosquatting.matches[0].packageName, 'express')
})

test('registry outage produces NEEDS_REVIEW and never ALLOW', async () => {
  const { fetchImpl } = createMockFetch({ unavailable: ['registry.npmjs.org'] })
  const report = await verifierFor(fetchImpl)({
    packageName: 'express',
    ecosystem: 'npm',
  })

  assert.equal(report.verdict, 'NEEDS_REVIEW')
  assert.equal(report.checks.registry, 'NEEDS_REVIEW')
  assert.equal(report.checks.osv, 'NOT_RUN')
})

test('OSV outage produces NEEDS_REVIEW and never ALLOW', async () => {
  const { fetchImpl } = createMockFetch({ unavailable: ['api.osv.dev'] })
  const report = await verifierFor(fetchImpl)({
    packageName: 'express',
    ecosystem: 'npm',
  })

  assert.equal(report.verdict, 'NEEDS_REVIEW')
  assert.equal(report.checks.osv, 'NEEDS_REVIEW')
})

test('rejects invalid ecosystem and package names', async () => {
  const verifier = verifierFor(async () => {
    throw new Error('Network must not be used for invalid input')
  })
  await assert.rejects(
    verifier({ packageName: 'express', ecosystem: 'rubygems' }),
    (error) => error.status === 400,
  )
  await assert.rejects(
    verifier({ packageName: '../etc/passwd', ecosystem: 'npm' }),
    (error) => error.status === 400,
  )
})

test('an explicit malicious-package marker in an advisory is blocking', async () => {
  const { fetchImpl } = createMockFetch({
    osv: {
      vulns: [{
        id: 'MAL-1',
        summary: 'Confirmed malicious package',
        database_specific: { malware: true },
      }],
    },
  })
  const report = await verifierFor(fetchImpl)({
    packageName: 'express',
    ecosystem: 'npm',
  })
  assert.equal(report.verdict, 'BLOCK')
})

test('a pinned older version is disclosed but is not blocked for being older', async () => {
  const { fetchImpl } = createMockFetch()
  const report = await verifierFor(fetchImpl)({
    packageName: 'express',
    version: '4.21.2',
    ecosystem: 'npm',
  })
  assert.equal(report.versionInfo.differsFromLatest, true)
  assert.equal(report.checks.version, 'PASSED')
  assert.ok(report.warnings.some((warning) => warning.includes('not the latest')))
})

test('a GitHub release mismatch requires review without automatically blocking', async () => {
  const { fetchImpl } = createMockFetch({ githubReleaseTag: 'v4.21.2' })
  const report = await verifierFor(fetchImpl)({
    packageName: 'express',
    ecosystem: 'npm',
  })

  assert.equal(report.repository.releaseComparison.status, 'MISMATCH')
  assert.equal(report.checks.repository, 'NEEDS_REVIEW')
  assert.equal(report.verdict, 'NEEDS_REVIEW')
})

test('npm lifecycle script declarations require review and are never executed', async () => {
  const metadataWithLifecycleScript = structuredClone(npmMetadata)
  metadataWithLifecycleScript.versions['5.1.0'].scripts = {
    postinstall: 'node untrusted.js',
  }
  const { fetchImpl } = createMockFetch({ npm: metadataWithLifecycleScript })
  const report = await verifierFor(fetchImpl)({
    packageName: 'express',
    ecosystem: 'npm',
  })

  assert.equal(report.verdict, 'NEEDS_REVIEW')
  assert.equal(report.staticInspection.executedPackageCode, false)
  assert.equal(report.staticInspection.findings[0].script, 'postinstall')
})
