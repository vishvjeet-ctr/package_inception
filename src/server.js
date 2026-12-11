import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import express from 'express'
import { env } from './config/env.js'
import { createConfiguredAgent } from './agent/create-agent.js'
import { analyzeDependencyTree, checkDependencyPolicy, verifyPackage } from './services/verification-worker-client.js'
import { createChatRouter } from './routes/chat.routes.js'
import { createPackageRouter, createVerificationHistory } from './routes/package.routes.js'
import { createSandboxRouter } from './routes/sandbox.routes.js'
import { createRateLimiter } from './utils/rate-limit.js'
import { createSandboxManagerClient } from './services/sandbox-manager-client.js'

const publicDirectory = join(dirname(fileURLToPath(import.meta.url)), 'public')

export function createApp({
  verifier = verifyPackage,
  policyChecker = checkDependencyPolicy,
  dependencyAnalyzer = analyzeDependencyTree,
  agent = createConfiguredAgent(),
  history = createVerificationHistory({ dbPath: env.reportDatabasePath }),
  sandboxManager = createSandboxManagerClient(),
} = {}) {
  const app = express()
  app.disable('x-powered-by')
  app.use('/api/packages/policy-check', express.json({ limit: '4mb' }))
  app.use(express.json({ limit: '4mb' }))
  app.use((req, res, next) => {
    const startedAt = Date.now()
    res.on('finish', () => {
      console.info(`${req.method} ${req.path} ${res.statusCode} ${Date.now() - startedAt}ms`)
    })
    next()
  })
  app.use(express.static(publicDirectory))

  app.get('/health', async (req, res, next) => {
    const googleConfigured = Boolean(env.googleApiKey)
    try {
      const sandboxHealth = typeof sandboxManager.health === 'function'
        ? await sandboxManager.health()
        : { status: 'not_checked' }
      return res.status(200).json({
        status: googleConfigured ? 'ok' : 'degraded',
        services: {
          api: 'available',
          verificationWorker: 'configured',
          gemini: googleConfigured ? 'configured' : 'not_configured',
          sandboxManager: sandboxHealth,
        },
        uptimeSeconds: Math.floor(process.uptime()),
      })
    } catch (error) {
      return next(error)
    }
  })

  app.use('/api/packages', createPackageRouter({
    verifyPackage: verifier,
    checkDependencyPolicy: policyChecker,
    analyzeTree: dependencyAnalyzer,
    history,
    limiter: createRateLimiter({ windowMs: 60_000, max: 30 }),
  }))
  app.use('/api/sandbox', createSandboxRouter({
    managerClient: sandboxManager,
    limiter: createRateLimiter({ windowMs: 60_000, max: 10 }),
  }))
  app.use('/chat', createChatRouter({
    agent,
    limiter: createRateLimiter({ windowMs: 60_000, max: 20 }),
  }))

  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error)
    const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 600
      ? error.status
      : 500
    console.error(`${req.method} ${req.path} failed: ${error.message}`)
    return res.status(status).json({
      error: status === 500 ? 'The request could not be completed.' : error.message,
    })
  })

  return app
}

export function startServer() {
  const app = createApp()
  return app.listen(env.port, () => {
    console.info(`SlopSquat Shield API is listening on port ${env.port}.`)
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startServer()
}
