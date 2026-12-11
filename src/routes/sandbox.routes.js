import { Router } from 'express'
import { verifyPackage } from '../services/verification-worker-client.js'
import { createSandboxVerificationEvidence } from '../services/sandbox-manager-client.js'

export function createSandboxRouter({
  managerClient,
  limiter,
  verifier = verifyPackage,
}) {
  const router = Router()
  router.use(limiter)

  router.get('/jobs', async (req, res, next) => {
    try {
      return res.json(await managerClient.listJobs())
    } catch (error) {
      return next(error)
    }
  })

  router.post('/jobs', async (req, res, next) => {
    try {
      const body = req.body ?? {}
      const verificationReport = await verifier({
        packageName: body.packageName,
        version: body.version,
        ecosystem: body.ecosystem,
      })
      const version = verificationReport.versionInfo?.resolved
      if (typeof version !== 'string') {
        const error = new Error('The package verification did not resolve an exact registry version.')
        error.status = 409
        throw error
      }
      const job = await managerClient.createJob({
        packageName: body.packageName,
        version,
        ecosystem: body.ecosystem,
        reason: body.reason,
        profile: body.testProfile,
        verificationReport: createSandboxVerificationEvidence(verificationReport, body, version),
      })
      return res.status(202).json(job)
    } catch (error) {
      return next(error)
    }
  })

  router.get('/jobs/:jobId', async (req, res, next) => {
    try {
      return res.json(await managerClient.getJob(req.params.jobId))
    } catch (error) {
      return next(error)
    }
  })

  router.get('/jobs/:jobId/report', async (req, res, next) => {
    try {
      return res.json(await managerClient.getReport(req.params.jobId))
    } catch (error) {
      return next(error)
    }
  })

  router.post('/jobs/:jobId/cancel', async (req, res, next) => {
    try {
      return res.json(await managerClient.cancelJob(req.params.jobId))
    } catch (error) {
      return next(error)
    }
  })

  return router
}
