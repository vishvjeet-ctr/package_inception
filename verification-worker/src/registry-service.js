import { fetchNpmPackage } from './registries/npm.js'
import { fetchPyPiPackage } from './registries/pypi.js'

const adapters = {
  npm: fetchNpmPackage,
  pypi: fetchPyPiPackage,
}

export async function getRegistryPackage(packageName, ecosystem, fetchImpl = fetch) {
  const adapter = adapters[ecosystem]
  if (!adapter) throw new Error(`Unsupported package ecosystem: ${ecosystem}`)
  return adapter(packageName, fetchImpl)
}

export function normalizePackageName(packageName, ecosystem) {
  return ecosystem === 'pypi'
    ? packageName.toLowerCase().replace(/[-_.]+/g, '-')
    : packageName
}
