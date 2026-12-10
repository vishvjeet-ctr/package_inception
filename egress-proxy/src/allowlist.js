const allowedHosts = new Set([
  'registry.npmjs.org',
  'pypi.org',
  'files.pythonhosted.org',
  'api.osv.dev',
  'api.github.com',
])

export function isApprovedConnectTarget(authority) {
  const separator = authority.lastIndexOf(':')
  if (separator <= 0) return false
  const hostname = authority.slice(0, separator).toLowerCase()
  const targetPort = authority.slice(separator + 1)
  return allowedHosts.has(hostname) && targetPort === '443'
}
