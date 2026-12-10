import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { FixedRegistryClient, inspectTarGzip, registryLimits } from '../registry.js'
import { makeTarGzip, validInput } from './helpers.js'

test('npm artifact download is restricted to fixed metadata and artifact hosts and checks integrity', async () => {
  const archive = makeTarGzip({ 'package/index.js': 'export default 1' })
  const digest = createHash('sha512').update(archive).digest('base64')
  const metadataUrl = 'https://registry.npmjs.org/example-package/1.2.3'
  const artifactUrl = 'https://registry.npmjs.org/example-package/-/example-package-1.2.3.tgz'
  const requests = []
  const client = new FixedRegistryClient({
    httpsProxy: 'http://egress-proxy:3128',
    requestImpl: async (url) => {
      requests.push(url)
      if (url === metadataUrl) {
        return Buffer.from(JSON.stringify({
          name: 'example-package',
          version: '1.2.3',
          dist: { tarball: artifactUrl, integrity: `sha512-${digest}` },
        }))
      }
      if (url === artifactUrl) return archive
      throw new Error('Unexpected request.')
    },
  })
  const result = await client.fetchArtifact(validInput())
  assert.deepEqual(requests, [metadataUrl, artifactUrl])
  assert.equal(result.sha256, createHash('sha256').update(archive).digest('hex'))
  assert.equal(result.artifactHost, 'registry.npmjs.org')
})

test('registry metadata cannot redirect artifact fetches to an arbitrary host', async () => {
  const requests = []
  const client = new FixedRegistryClient({
    httpsProxy: 'http://egress-proxy:3128',
    requestImpl: async (url) => {
      requests.push(url)
      return Buffer.from(JSON.stringify({
        name: 'example-package',
        version: '1.2.3',
        dist: {
          tarball: 'https://attacker.example/payload.tgz',
          integrity: 'sha512-YWJj',
        },
      }))
    },
  })
  await assert.rejects(client.fetchArtifact(validInput()), /approved tarball path policy/)
  assert.equal(requests.length, 1)
  assert.equal(requests[0], 'https://registry.npmjs.org/example-package/1.2.3')
})

test('PyPI source archives use fixed metadata and file hosts and verify SHA-256', async () => {
  const archive = makeTarGzip({ 'source/PKG-INFO': 'Name: requests\nVersion: 1.2.3\n' })
  const digest = createHash('sha256').update(archive).digest('hex')
  const metadataUrl = 'https://pypi.org/pypi/requests/1.2.3/json'
  const artifactUrl = 'https://files.pythonhosted.org/packages/example/requests-1.2.3.tar.gz'
  const requests = []
  const client = new FixedRegistryClient({
    httpsProxy: 'http://egress-proxy:3128',
    requestImpl: async (url) => {
      requests.push(url)
      if (url === metadataUrl) {
        return Buffer.from(JSON.stringify({
          info: { name: 'requests', version: '1.2.3' },
          urls: [{
            packagetype: 'sdist',
            url: artifactUrl,
            digests: { sha256: digest },
          }],
        }))
      }
      if (url === artifactUrl) return archive
      throw new Error('Unexpected request.')
    },
  })
  const result = await client.fetchArtifact(validInput({
    packageName: 'requests',
    ecosystem: 'pypi',
    version: '1.2.3',
  }))
  assert.deepEqual(requests, [metadataUrl, artifactUrl])
  assert.equal(result.sha256, digest)
  assert.equal(result.artifactHost, 'files.pythonhosted.org')
})

test('artifact integrity mismatch fails closed and source inspection reports only bounded static indicators', async () => {
  const archive = makeTarGzip({ 'package/index.py': 'import os\nos.system("true")' })
  const client = new FixedRegistryClient({
    httpsProxy: 'http://egress-proxy:3128',
    requestImpl: async (url) => url.endsWith('/1.2.3')
      ? Buffer.from(JSON.stringify({
        name: 'example-package',
        version: '1.2.3',
        dist: {
          tarball: 'https://registry.npmjs.org/example-package/-/example-package-1.2.3.tgz',
          integrity: 'sha512-YWJj',
        },
      }))
      : archive,
  })
  await assert.rejects(client.fetchArtifact(validInput()), /integrity digest/)
  const scan = inspectTarGzip(archive, 'pypi')
  assert.equal(scan.status, 'NEEDS_REVIEW')
  assert.ok(scan.findings.some(({ type }) => type === 'process-execution-api'))
  assert.ok(registryLimits.expandedBytes <= 40 * 1024 * 1024)
})

test('unsafe tar entries and expansion beyond limits are inconclusive', () => {
  const traversal = makeTarGzip({ 'package/../escape.js': 'eval("x")' })
  const scan = inspectTarGzip(traversal, 'npm')
  assert.equal(scan.status, 'INCONCLUSIVE')
  assert.match(scan.reason, /unsafe/)
})
