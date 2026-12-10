import { fetchJson, HttpServiceError } from '../utils/http.js'

export async function fetchPyPiPackage(packageName, fetchImpl) {
  const url = `https://pypi.org/pypi/${encodeURIComponent(packageName)}/json`
  let metadata
  try {
    metadata = await fetchJson(fetchImpl, url)
  } catch (error) {
    if (error instanceof HttpServiceError && error.status === 404) return null
    throw error
  }

  const info = metadata.info ?? {}
  const releases = metadata.releases ?? {}
  const releaseDates = Object.entries(releases)
    .map(([version, files]) => ({
      version,
      date: files?.find((file) => file.upload_time_iso_8601)?.upload_time_iso_8601 ??
        files?.[0]?.upload_time ?? null,
    }))

  return {
    name: info.name,
    description: info.summary ?? '',
    maintainers: [info.author, info.maintainer].filter(Boolean).map((name) => ({ name })),
    publisher: info.author ?? null,
    repository: info.project_urls?.Source ?? info.project_urls?.Repository ??
      info.project_urls?.Homepage ?? null,
    homepage: info.home_page ?? info.project_urls?.Homepage ?? null,
    license: info.license || null,
    latestVersion: info.version ?? null,
    versions: Object.keys(releases),
    versionCount: Object.keys(releases).length,
    releaseDates,
    requestedVersionDate: null,
    registryUrl: url,
    deprecated: Boolean(info.deprecated),
  }
}
