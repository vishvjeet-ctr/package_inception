import { config } from 'dotenv'

config({ quiet: true })

const port = Number.parseInt(process.env.PORT ?? '5000', 10)

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error('PORT must be an integer between 1 and 65535.')
}

export const env = {
  port,
  googleApiKey: process.env.GOOGLE_API_KEY || process.env.GEMINI_API_KEY,
  googleModel: process.env.GOOGLE_MODEL ?? 'gemini-2.5-flash',
  verificationWorkerUrl: process.env.VERIFICATION_WORKER_URL ?? 'http://verification-worker:7001',
  verificationWorkerTimeoutMs: 45_000,
  maxWorkerResponseBytes: 2 * 1024 * 1024,
  sandboxManagerUrl: process.env.SANDBOX_MANAGER_URL ?? 'http://sandbox-manager:7003',
  sandboxManagerToken: process.env.SANDBOX_MANAGER_TOKEN ?? '',
  sandboxManagerTimeoutMs: 10_000,
  reportDatabasePath: process.env.REPORT_DATABASE_PATH ?? ':memory:',
  mcpBearerToken: process.env.MCP_BEARER_TOKEN ?? '',
}
