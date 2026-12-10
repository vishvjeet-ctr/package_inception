function positiveInteger(value, fallback) {
  if (value === undefined || value.trim() === '') return fallback
  const parsed = Number(value)
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error('Worker timeout and port settings must be positive integers.')
  }
  return parsed
}

export const env = {
  port: positiveInteger(process.env.WORKER_PORT, 7001),
  jobTimeoutMs: positiveInteger(process.env.WORKER_JOB_TIMEOUT_MS, 40_000),
  registryTimeoutMs: positiveInteger(process.env.REGISTRY_TIMEOUT_MS, 8_000),
  maxResponseBytes: 2 * 1024 * 1024,
}
