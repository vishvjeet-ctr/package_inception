import { MemoryCache } from '../verification-worker/src/utils/cache.js'
import { createPackageVerifier } from '../verification-worker/src/package-verifier.js'

export const npmMetadata = {
  name: 'express',
  description: 'Fast, unopinionated, minimalist web framework',
  maintainers: [{ name: 'express-team', email: 'team@example.invalid' }],
  _npmUser: { name: 'express-team' },
  repository: { type: 'git', url: 'git+https://github.com/expressjs/express.git' },
  homepage: 'https://expressjs.com',
  license: 'MIT',
  'dist-tags': { latest: '5.1.0' },
  versions: Object.fromEntries([
    '1.0.0',
    '2.0.0',
    '3.0.0',
    '4.0.0',
    '4.21.2',
    '5.1.0',
  ].map((version) => [version, { version }])),
  time: {
    created: '2010-01-01T00:00:00.000Z',
    '1.0.0': '2010-01-02T00:00:00.000Z',
    '2.0.0': '2012-01-02T00:00:00.000Z',
    '3.0.0': '2014-01-02T00:00:00.000Z',
    '4.0.0': '2016-01-02T00:00:00.000Z',
    '4.21.2': '2024-12-01T00:00:00.000Z',
    '5.1.0': '2025-03-31T00:00:00.000Z',
  },
}

export const pypiMetadata = {
  info: {
    name: 'Example-Package',
    summary: 'An example established Python project',
    author: 'Example Maintainer',
    maintainer: 'Example Maintainer',
    project_urls: { Source: 'https://github.com/example/example-package' },
    home_page: 'https://example.invalid',
    license: 'MIT',
    version: '2.0.0',
  },
  releases: Object.fromEntries([
    '1.0.0',
    '1.1.0',
    '1.2.0',
    '1.3.0',
    '1.4.0',
    '2.0.0',
  ].map((version, index) => [version, [{
    upload_time_iso_8601: `20${15 + index}-01-01T00:00:00.000Z`,
  }]])),
}

export function response(data, status = 200) {
  return new Response(data === null ? '' : JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

export function createMockFetch({
  npm = npmMetadata,
  pypi = pypiMetadata,
  osv = { vulns: [] },
  githubStatus = 200,
  githubReleaseTag = 'v5.1.0',
  unavailable = [],
} = {}) {
  const calls = []
  const fetchImpl = async (input, options = {}) => {
    const url = String(input)
    calls.push({ url, options })
    if (unavailable.some((match) => url.includes(match))) throw new Error('mock service unavailable')
    if (url.startsWith('https://registry.npmjs.org/')) {
      return npm ? response(npm) : response(null, 404)
    }
    if (url.startsWith('https://pypi.org/pypi/')) {
      return pypi ? response(pypi) : response(null, 404)
    }
    if (url === 'https://api.osv.dev/v1/query') return response(osv)
    if (url.endsWith('/releases/latest')) {
      return githubReleaseTag
        ? response({ tag_name: githubReleaseTag, html_url: url })
        : response({ message: 'Not Found' }, 404)
    }
    if (url.startsWith('https://api.github.com/repos/')) {
      return githubStatus === 200
        ? response({ html_url: url.replace('api.github.com/repos', 'github.com'), owner: { login: 'example' }, name: 'repo' })
        : response({ message: 'Not Found' }, githubStatus)
    }
    throw new Error(`Unexpected mock URL: ${url}`)
  }
  return { fetchImpl, calls }
}

export function verifierFor(fetchImpl) {
  return createPackageVerifier({
    fetchImpl,
    cacheInstance: new MemoryCache(),
    now: () => Date.parse('2026-12-09T00:00:00.000Z'),
  })
}
