import test from 'node:test'
import assert from 'node:assert/strict'
import {
  analyzeDependencyTree,
  parsePyPiRequirements,
} from '../verification-worker/src/dependency-tree-analyzer.js'

test('dependency-tree analysis includes transitive packages and exact-version OSV results', async () => {
  const lockfile = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { express: '^5.0.0' } },
      'node_modules/express': { version: '5.0.1', integrity: 'sha512-express' },
      'node_modules/express/node_modules/accepts': { version: '2.0.0', integrity: 'sha512-accepts' },
    },
  })
  let osvRequest
  const report = await analyzeDependencyTree({
    ecosystem: 'npm',
    format: 'npm-package-lock',
    lockfile,
  }, {
    fetchImpl: async (url, options) => {
      if (url === 'https://api.osv.dev/v1/querybatch') {
        osvRequest = { url, body: JSON.parse(options.body) }
        return new Response(JSON.stringify({
          results: [
            { vulns: [{ id: 'GHSA-test', summary: 'Test advisory' }] },
            {},
          ],
        }))
      }
      const name = decodeURIComponent(new URL(url).pathname.split('/').pop())
      const version = name === 'express' ? '5.0.1' : '2.0.0'
      return new Response(JSON.stringify({
        name,
        description: '',
        maintainers: [],
        'dist-tags': { latest: version },
        versions: { [version]: {} },
        time: { [version]: '2025-01-01T00:00:00.000Z' },
      }))
    },
  })

  assert.equal(osvRequest.url, 'https://api.osv.dev/v1/querybatch')
  assert.equal(osvRequest.body.queries.length, 2)
  assert.equal(report.directDependencyCount, 1)
  assert.equal(report.transitiveDependencyCount, 1)
  assert.equal(report.dependencies[0].advisories[0].id, 'GHSA-test')
  assert.equal(report.analysisStatus, 'NEEDS_REVIEW')
  assert.equal('verdict' in report, false)
})

test('dependency-tree analysis rejects unpinned PyPI requirements', async () => {
  await assert.rejects(
    analyzeDependencyTree({
      ecosystem: 'pypi',
      format: 'requirements',
      lockfile: 'requests>=2.0',
    }),
    /must pin a package with ==version/,
  )
})

test('PyPI requirements parser accepts SHA-256 hashes and tracks integrity', () => {
  const hashA = 'a'.repeat(64)
  const hashB = 'b'.repeat(64)
  const dependencies = parsePyPiRequirements(
    `requests==2.32.0 \\\n  --hash=sha256:${hashA} \\\n  --hash=sha256:${hashB}\n`,
  )

  assert.equal(dependencies[0].integrityPresent, true)
  assert.deepEqual(dependencies[0].hashes, [hashA, hashB])
})

test('PyPI requirements parser rejects malformed hash options and continuations', () => {
  assert.throws(
    () => parsePyPiRequirements(`requests==2.32.0 \\\nrequests==2.31.0\n`),
    /must continue the previous package's hash options/,
  )
  assert.throws(
    () => parsePyPiRequirements(`requests==2.32.0 --hash=sha256:${'a'.repeat(63)}`),
    /invalid artifact hash/,
  )
})
