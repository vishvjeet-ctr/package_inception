export const sandboxReasons = [
  'SUSPICIOUS_INSTALL_SCRIPT',
  'SUSPICIOUS_SOURCE_CODE',
  'CONFLICTING_EVIDENCE',
  'INSTALL_TIME_BEHAVIOUR',
  'ADVISORY_REACHABILITY',
  'EXPLICIT_ANALYST_REQUEST',
  'EXPLICIT_CODING_AGENT_REQUEST',
  'INCOMPLETE_EVIDENCE',
]

export const sandboxTestProfiles = [
  'STATIC_INSPECTION',
  'INSTALL_BEHAVIOUR',
  'IMPORT_SMOKE_TEST',
  'ADVISORY_REACHABILITY',
  'COMPATIBILITY_TEST',
]

export function determineSandboxEscalation(report) {
  const reasons = []
  const lifecycleScripts = report?.staticInspection?.findings ?? []
  const sourceFindings = report?.archiveInspection?.findings ?? report?.findings ?? []

  if (lifecycleScripts.length) reasons.push('SUSPICIOUS_INSTALL_SCRIPT')
  if (sourceFindings.length || report?.staticInspection?.sourceFindings?.length) {
    reasons.push('SUSPICIOUS_SOURCE_CODE')
  }
  if (report?.metadata?.conflicts?.length || report?.evidenceConflict === true) {
    reasons.push('CONFLICTING_EVIDENCE')
  }
  if ((report?.vulnerabilities?.length ?? 0) > 0) reasons.push('ADVISORY_REACHABILITY')

  const requiredChecks = ['registry', 'version', 'metadata', 'osv', 'staticInspection']
  if (requiredChecks.some((check) =>
    ['NEEDS_REVIEW', 'FAILED', 'NOT_RUN'].includes(report?.checks?.[check]))) {
    reasons.push('INCOMPLETE_EVIDENCE')
  }

  const uniqueReasons = [...new Set(reasons)]
  return {
    recommended: uniqueReasons.length > 0,
    reasons: uniqueReasons,
    executionTriggered: false,
    limitations: [
      'This deterministic recommendation does not start dynamic execution.',
      'Static inspection may be automatically escalated by the MCP verification tool; dynamic execution requires an explicit request.',
    ],
  }
}

export function combineSandboxEvidence(originalReport, sandboxReport) {
  const vulnerabilities = originalReport?.vulnerabilities ?? []
  const advisoryStatus = vulnerabilities.length
    ? 'CONFIRMED_AFFECTED'
    : originalReport?.checks?.osv === 'PASSED'
      ? 'NO_KNOWN_MATCH'
      : 'UNKNOWN'
  const completed = sandboxReport?.status === 'COMPLETED'
  const sandboxAssessment = !completed
    ? sandboxReport?.status === 'NOT_RUN' ? 'NOT_RUN' : 'INCONCLUSIVE'
    : sandboxReport.suspiciousBehaviourObserved === true
      ? 'SUSPICIOUS_BEHAVIOUR_OBSERVED'
      : sandboxReport.suspiciousBehaviourObserved === false
        ? 'NO_SUSPICIOUS_BEHAVIOUR_OBSERVED'
        : 'INCONCLUSIVE'
  const exploitabilityAssessment = advisoryStatus !== 'CONFIRMED_AFFECTED'
    ? 'NOT_APPLICABLE'
    : sandboxReport?.affectedPathReached === true
      ? 'REACHABLE'
      : completed && sandboxReport?.affectedPathReached === false
        ? 'NOT_REPRODUCED'
        : 'UNKNOWN'
  const verdict = originalReport?.verdict === 'BLOCK'
    ? 'BLOCK'
    : advisoryStatus === 'CONFIRMED_AFFECTED' ||
        sandboxAssessment === 'SUSPICIOUS_BEHAVIOUR_OBSERVED' ||
        sandboxAssessment === 'INCONCLUSIVE'
      ? 'NEEDS_REVIEW'
      : originalReport?.verdict === 'ALLOW'
        ? 'ALLOW'
        : 'NEEDS_REVIEW'

  return {
    ...originalReport,
    vulnerabilities,
    advisoryStatus,
    exploitabilityAssessment,
    sandboxAssessment,
    sandboxReport,
    verdict,
  }
}
