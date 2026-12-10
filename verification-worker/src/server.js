import { pathToFileURL } from 'node:url'
import express from 'express'
import { ProxyAgent, setGlobalDispatcher } from 'undici'
import { env } from './config/env.js'
import { verifyPackage } from './package-verifier.js'
import { runVerificationJob } from './job-runner.js'
import { runArchiveInspectionJob } from './archive-job-runner.js'
import { inspectPackageArchive } from './archive-inspector.js'
import { analyzeDependencyTree } from './dependency-tree-analyzer.js'
import { createDependencyPolicyChecker } from './dependency-policy-checker.js'

export function configureEgressProxy(proxyUrl = process.env.HTTPS_PROXY) {
  let parsedProxyUrl
  try {
    parsedProxyUrl = new URL(proxyUrl)
  } catch {
    throw new Error('HTTPS_PROXY must point to the controlled egress proxy.')
  }
  if (parsedProxyUrl.protocol !== 'http:' || parsedProxyUrl.hostname !== 'egress-proxy' ||
      parsedProxyUrl.port !== '3128' || parsedProxyUrl.username || parsedProxyUrl.password ||
      parsedProxyUrl.pathname !== '/' || parsedProxyUrl.search || parsedProxyUrl.hash) {
    throw new Error('HTTPS_PROXY must use the approved egress-proxy service.')
  }
  setGlobalDispatcher(new ProxyAgent(parsedProxyUrl.href))
}

export function createWorkerApp({
  verifier = verifyPackage,
  jobRunner = runVerificationJob,
  archiveInspector = inspectPackageArchive,
  archiveJobRunner = runArchiveInspectionJob,
  dependencyAnalyzer = analyzeDependencyTree,
  policyChecker = createDependencyPolicyChecker({ verifier }),
} = {}) {
  const app = express()
  app.disable('x-powered-by')
  app.use(express.json({ limit: '4mb' }))

  app.get('/health', (req, res) => res.json({
    status: 'ok',
    egressProxyConfigured: Boolean(process.env.HTTPS_PROXY),
  }))

  app.post('/verify', async (req, res) => {
    try {
      const report = await jobRunner(req.body ?? null, { verifier })
      return res.json(report)
    } catch (error) {
      const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 600
        ? error.status
        : 500
      if (status >= 500) {
        console.error(`Verification job failed: ${error.message}`)
      }
      return res.status(status).json({
        error: status === 500 ? 'The verification worker could not complete the request.' : error.message,
        ...(Array.isArray(error.details) ? { details: error.details } : {}),
      })
    }
  })

  app.post('/inspect', async (req, res) => {
    try {
      const report = await archiveJobRunner(req.body ?? null, { inspector: archiveInspector })
      return res.json(report)
    } catch (error) {
      const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 600
        ? error.status
        : 500
      if (status >= 500) console.error(`Archive inspection failed: ${error.message}`)
      return res.status(status).json({
        error: status === 500 ? 'The worker could not inspect the package archive.' : error.message,
        ...(Array.isArray(error.details) ? { details: error.details } : {}),
      })
    }
  })

  app.post('/dependency-tree', async (req, res) => {
    try {
      return res.json(await dependencyAnalyzer(req.body ?? null))
    } catch (error) {
      const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 600
        ? error.status
        : 500
      if (status >= 500) console.error(`Dependency tree analysis failed: ${error.message}`)
      return res.status(status).json({
        error: status === 500 ? 'The worker could not analyze the dependency tree.' : error.message,
        ...(Array.isArray(error.details) ? { details: error.details } : {}),
      })
    }
  })

  app.post('/policy-check', async (req, res) => {
    try {
      return res.json(await policyChecker(req.body ?? null))
    } catch (error) {
      const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 600
        ? error.status
        : 500
      if (status >= 500) console.error(`Dependency policy check failed: ${error.message}`)
      return res.status(status).json({
        error: status === 500 ? 'The worker could not check dependency policy.' : error.message,
      })
    }
  })

  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error)
    const status = error.status === 413 ? 413 : 400
    return res.status(status).json({ error: status === 413 ? 'Request body is too large.' : 'Invalid JSON request.' })
  })

  return app
}

export function startWorkerServer() {
  configureEgressProxy()
  const server = createWorkerApp().listen(env.port, '0.0.0.0', () => {
    console.info(`SlopSquat verification worker listening on port ${env.port}.`)
  })
  server.requestTimeout = 10_000
  return server
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    startWorkerServer()
  } catch (error) {
    console.error(`Verification worker startup failed: ${error.message}`)
    process.exitCode = 1
  }
}
