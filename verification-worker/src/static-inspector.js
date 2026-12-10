export function inspectStaticMetadata(metadata, requestedVersion) {
  const scripts = metadata.lifecycleScripts?.find(
    ({ version }) => version === requestedVersion,
  )?.scripts ?? []

  const findings = scripts.map(({ name, command }) => ({
    type: 'lifecycle-script',
    script: name,
    command,
    detail: 'A package lifecycle script is declared in registry metadata; it was not executed.',
  }))

  return {
    status: findings.length ? 'NEEDS_REVIEW' : 'PASSED',
    findings,
    inspected: ['registry metadata', 'declared lifecycle scripts'],
    executedPackageCode: false,
  }
}
