function isConfirmedBlockingAdvisory(vulnerabilities) {
  return vulnerabilities.some(({ databaseSpecific = {} }) =>
    databaseSpecific.malware === true ||
    databaseSpecific.is_malware === true ||
    databaseSpecific.malicious === true,
  )
}

export function calculateVerdict(report) {
  if (report.registry?.exists === false) {
    return {
      verdict: 'BLOCK',
      riskLevel: 'HIGH',
      recommendation: 'Do not use this package: it does not exist in the declared official registry.',
    }
  }

  if (isConfirmedBlockingAdvisory(report.vulnerabilities ?? [])) {
    return {
      verdict: 'BLOCK',
      riskLevel: 'HIGH',
      recommendation: 'Do not use this package version: an applicable blocking malicious-package advisory was found.',
    }
  }

  const reviewRequired = Object.values(report.checks ?? {}).some((status) =>
    status === 'NEEDS_REVIEW' || status === 'FAILED' || status === 'NOT_RUN',
  ) || (report.vulnerabilities?.length ?? 0) > 0

  if (reviewRequired) {
    return {
      verdict: 'NEEDS_REVIEW',
      riskLevel: report.vulnerabilities?.length ? 'HIGH' : 'MEDIUM',
      recommendation: 'Review the evidence and warnings before adopting this package version.',
    }
  }

  return {
    verdict: 'ALLOW',
    riskLevel: 'LOW',
    recommendation: 'No blocking issue was discovered by the completed checks. This is not a guarantee of safety.',
  }
}
