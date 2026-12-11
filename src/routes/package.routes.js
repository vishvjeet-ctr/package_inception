import { Router } from 'express'
import { createReportStore } from '../services/report-store.js'
import { analyzeDependencyTree } from '../services/verification-worker-client.js'

export function createPackageRouter({
  verifyPackage,
  checkDependencyPolicy,
  analyzeTree = analyzeDependencyTree,
  history,
  limiter,
}) {
  const router = Router()
  router.use(limiter)

  router.post('/verify', createPackageVerifyHandler({ verifyPackage, history }))
  router.post('/dependency-tree', createDependencyTreeHandler({ analyzeTree, history }))
  router.post('/policy-check', createDependencyPolicyHandler({ checkDependencyPolicy, history }))
  router.get('/reports', createPackageReportsHandler({ history }))
  router.get('/reports/:reportId', createSecurityReportHandler({ history }))
  router.get('/:ecosystem/:name', createPackageHistoryHandler({ history }))

  return router
}

export function createDependencyTreeHandler({ analyzeTree, history }) {
  return async (req, res, next) => {
    try {
      const report = await analyzeTree(req.body ?? null)
      return res.json(history.record(report, { type: 'dependency-tree' }))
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

export function createPackageReportsHandler({ history }) {
  return (req, res) => {
    const rawLimit = req.query.limit ?? '100'
    const rawOffset = req.query.offset ?? '0'
    if (!/^\d+$/.test(rawLimit) || !/^\d+$/.test(rawOffset)) {
      return res.status(400).json({ error: 'limit and offset must be non-negative integers.' })
    }
    const limit = Number(rawLimit)
    const offset = Number(rawOffset)
    if (limit < 1 || limit > 100 || offset > 5_000) {
      return res.status(400).json({ error: 'limit must be between 1 and 100 and offset cannot exceed 5000.' })
    }
    return res.json(history.list({ limit, offset }))
  }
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
    list(options) {
      return store.list(options)
    },
    close() {
      store.close()
    },
  }
}
