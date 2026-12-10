import { fetchJson, HttpServiceError } from './utils/http.js'

function githubCoordinates(repositoryUrl) {
  if (!repositoryUrl || typeof repositoryUrl !== 'string') return null

  let match = repositoryUrl.match(/^git@github\.com:([^/]+)\/([^/]+?)(?:\.git)?$/i)
  if (match) return { owner: match[1], repository: match[2] }

  try {
    const normalized = repositoryUrl.replace(/^git\+/, '').replace(/^git:\/\//, 'https://')
    const url = new URL(normalized)
    if (url.hostname.toLowerCase() !== 'github.com') return null
    const segments = url.pathname.split('/').filter(Boolean)
    if (segments.length < 2) return null
    return {
      owner: segments[0],
      repository: segments[1].replace(/\.git$/i, ''),
    }
  } catch {
    return null
  }
}

export async function verifyRepository(repositoryUrl, { fetchImpl = fetch, expectedLatestVersion } = {}) {
  const coordinates = githubCoordinates(repositoryUrl)
  if (!coordinates) {
    return { status: 'NOT_APPLICABLE', url: repositoryUrl ?? null, verified: false }
  }

  const { owner, repository } = coordinates
  const apiBase = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repository)}`
  const url = apiBase
  try {
    const data = await fetchJson(fetchImpl, url, {
      headers: { accept: 'application/vnd.github+json' },
    })
    const result = {
      status: 'PASSED',
      url: data.html_url ?? `https://github.com/${owner}/${repository}`,
      verified: true,
      owner: data.owner?.login ?? owner,
      repository: data.name ?? repository,
    }

    try {
      const release = await fetchJson(fetchImpl, `${apiBase}/releases/latest`, {
        headers: { accept: 'application/vnd.github+json' },
      })
      const releaseVersion = typeof release.tag_name === 'string'
        ? release.tag_name.replace(/^v(?=\d)/i, '')
        : null
      const matchesLatest = Boolean(
        releaseVersion &&
        expectedLatestVersion &&
        releaseVersion === expectedLatestVersion.replace(/^v(?=\d)/i, ''),
      )
      result.releaseComparison = {
        status: releaseVersion
          ? matchesLatest ? 'MATCHED' : 'MISMATCH'
          : 'UNAVAILABLE',
        registryLatestVersion: expectedLatestVersion ?? null,
        repositoryLatestRelease: releaseVersion,
        url: release.html_url ?? null,
      }
      if (result.releaseComparison.status === 'MISMATCH') {
        result.status = 'NEEDS_REVIEW'
        result.reason = 'The latest GitHub release tag differs from the registry latest version.'
      } else if (result.releaseComparison.status === 'UNAVAILABLE') {
        result.status = 'NEEDS_REVIEW'
        result.reason = 'The latest GitHub release did not include a comparable version tag.'
      }
    } catch (error) {
      if (error instanceof HttpServiceError && error.status === 404) {
        result.releaseComparison = {
          status: 'NOT_AVAILABLE',
          registryLatestVersion: expectedLatestVersion ?? null,
          repositoryLatestRelease: null,
          url: null,
        }
      } else {
        result.status = 'NEEDS_REVIEW'
        result.reason = 'GitHub release metadata could not be compared.'
        result.releaseComparison = {
          status: 'UNAVAILABLE',
          registryLatestVersion: expectedLatestVersion ?? null,
          repositoryLatestRelease: null,
          url: null,
        }
      }
    }

    return result
  } catch (error) {
    if (error instanceof HttpServiceError && error.status === 404) {
      return { status: 'NEEDS_REVIEW', url, verified: false, reason: 'GitHub repository was not found.' }
    }
    return { status: 'NEEDS_REVIEW', url, verified: false, reason: 'GitHub repository verification was unavailable.' }
  }
}
