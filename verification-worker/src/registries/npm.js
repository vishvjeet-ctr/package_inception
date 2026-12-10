import { fetchJson, HttpServiceError } from '../utils/http.js'

export async function fetchNpmPackage(packageName, fetchImpl) {
  const encodedName = encodeURIComponent(packageName)
  const url = `https://registry.npmjs.org/${encodedName}`
  let metadata
  try {
    metadata = await fetchJson(fetchImpl, url)
  } catch (error) {
    if (error instanceof HttpServiceError && error.status === 404) return null
    throw error
  }

  const versions = metadata.versions ?? {}
  const releaseDates = Object.entries(metadata.time ?? {})
    .filter(([version]) => version !== 'created' && version !== 'modified')
    .map(([version, date]) => ({ version, date }))

  return {
    name: metadata.name,
    description: metadata.description ?? '',
    maintainers: (metadata.maintainers ?? []).map(({ name, email }) => ({ name, email })),
    publisher: metadata._npmUser?.name ?? null,
    repository: typeof metadata.repository === 'string'
      ? metadata.repository
      : metadata.repository?.url ?? null,
    homepage: metadata.homepage ?? null,
    license: typeof metadata.license === 'string' ? metadata.license : metadata.license?.type ?? null,
    latestVersion: metadata['dist-tags']?.latest ?? null,
    versions: Object.keys(versions),
    lifecycleScripts: Object.entries(versions)
      .map(([version, manifest]) => ({
        version,
        scripts: Object.entries(manifest.scripts ?? {})
          .filter(([name]) => ['preinstall', 'install', 'postinstall', 'prepare'].includes(name))
          .map(([name, command]) => ({ name, command: String(command) })),
      }))
      .filter(({ scripts }) => scripts.length > 0),
    deprecatedVersions: Object.entries(versions)
      .filter(([, versionMetadata]) => Boolean(versionMetadata.deprecated))
      .map(([version]) => version),
    versionCount: Object.keys(versions).length,
    releaseDates,
    requestedVersionDate: null,
    registryUrl: url,
  }
}
