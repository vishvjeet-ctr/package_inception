import { Router } from 'express'
import { createReportStore } from '../services/report-store.js'

export function createPackageRouter({ verifyPackage, checkDependencyPolicy, history, limiter }) {
  const router = Router()
  router.use(limiter)

  router.post('/verify', createPackageVerifyHandler({ verifyPackage, history }))
  router.post('/policy-check', createDependencyPolicyHandler({ checkDependencyPolicy, history }))
  router.get('/reports/:reportId', createSecurityReportHandler({ history }))
  router.get('/:ecosystem/:name', createPackageHistoryHandler({ history }))

  return router
}

export function createDependencyPolicyHandler({ checkDependencyPolicy, history }) {
  return async (req, res, next) => {
    try {
      const report = await checkDependencyPolicy(req.body ?? null)
      return res.json(history.record(report, { type: 'dependency-policy-check' }))
    } catch (error) {
      if (error.status === 400 || error.status === 413) {
        return res.status(error.status).json({
          error: error.message,
          ...(error.details ? { details: error.details } : {}),
        })
      }
      return next(error)
    }
  }
}

export function createPackageVerifyHandler({ verifyPackage, history }) {
  return async (req, res, next) => {
    try {
      const report = await verifyPackage(req.body ?? null)
      return res.json(history.record(report))
    } catch (error) {
      if (error.status === 400) {
        return res.status(400).json({
          error: error.message,
          ...(error.details ? { details: error.details } : {}),
        })
      }
      return next(error)
    }
  }
}

export function createSecurityReportHandler({ history }) {
  return (req, res) => {
    const { reportId } = req.params
    if (typeof reportId !== 'string' || reportId.length > 64) {
      return res.status(400).json({ error: 'Invalid report identifier.' })
    }
    const report = history.getById(reportId)
    if (!report) return res.status(404).json({ error: 'Security report was not found.' })
    return res.json(report)
  }
}

export function createPackageHistoryHandler({ history }) {
  return (req, res) => {
    const { ecosystem, name } = req.params
    if (!['npm', 'pypi'].includes(ecosystem) || typeof name !== 'string' || name.length > 214) {
      return res.status(400).json({ error: 'Invalid package history request.' })
    }
    return res.json({
      package: name,
      ecosystem,
      history: history.get(ecosystem, name),
      persistence: 'sqlite',
    })
  }
}

export function createVerificationHistory({ dbPath = ':memory:', maxReports = 20 } = {}) {
  const store = createReportStore({ dbPath })
  return {
    record(report, options) {
      return store.record(report, options)
    },
    get(ecosystem, packageName) {
      return store.get(ecosystem, packageName, maxReports)
    },
    getById(reportId) {
      return store.getById(reportId)
    },
    close() {
      store.close()
    },
  }
}
