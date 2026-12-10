function messageText(content) {
  if (typeof content === 'string') return content
  if (Array.isArray(content)) {
    return content
      .filter((part) => part?.type === 'text' && typeof part.text === 'string')
      .map((part) => part.text)
      .join('\n')
  }
  return ''
}

export function findVerificationResult(messages = []) {
  for (const message of messages) {
    const toolName = message.name ?? message.additional_kwargs?.name
    const isToolMessage = message.getType?.() === 'tool' || message.type === 'tool'
    if (!isToolMessage || (toolName && toolName !== 'verify_package')) continue

    try {
      const report = JSON.parse(messageText(message.content))
      if (report && typeof report.verdict === 'string' && report.checks) return report
    } catch {
      continue
    }
  }
  return null
}

export function isPackageVerificationRequest(prompt) {
  return /\b(verify|check|assess|review|is .* safe|safe to use|security|vulnerab|typosquat)\b/i.test(prompt)
}

export function renderVerificationResponse(report) {
  const evidence = report.evidence.map((item) => item.detail).filter(Boolean)
  const warnings = report.warnings.filter(Boolean)
  const lines = [
    `${report.verdict} — ${report.recommendation}`,
    `Package: ${report.package}@${report.version} (${report.ecosystem})`,
  ]
  if (evidence.length) lines.push(`Evidence: ${evidence.join(' ')}`)
  if (warnings.length) lines.push(`Warnings: ${warnings.join(' ')}`)
  lines.push('This result reflects only the checks reported; it is not a guarantee of safety.')
  return lines.join('\n')
}

export function finalChatResponse(messages, prompt) {
  const verification = findVerificationResult(messages)
  if (verification) {
    return { answer: renderVerificationResponse(verification), verification }
  }

  if (isPackageVerificationRequest(prompt)) {
    const error = new Error('The assistant did not complete package verification.')
    error.status = 502
    throw error
  }

  const finalMessage = messages.at(-1)
  return { answer: messageText(finalMessage?.content) }
}
