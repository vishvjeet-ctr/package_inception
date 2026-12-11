import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

function hashReport(serializedReport) {
  return createHash('sha256').update(serializedReport).digest('hex')
}

export function createReportStore({ dbPath = ':memory:', maxRows = 5_000 } = {}) {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(resolve(dbPath)), { recursive: true })
  }

  const database = new DatabaseSync(dbPath)
  database.exec(`
    PRAGMA busy_timeout = 5000;
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      report_type TEXT NOT NULL,
      package_name TEXT NOT NULL,
      ecosystem TEXT NOT NULL,
      version TEXT NOT NULL,
      verdict TEXT,
      report_json TEXT NOT NULL,
      integrity_sha256 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS reports_package_lookup
      ON reports (ecosystem, package_name, created_at DESC);
  `)

  const insertReport = database.prepare(`
    INSERT INTO reports (
      id, report_type, package_name, ecosystem, version, verdict,
      report_json, integrity_sha256, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `)
  const getReport = database.prepare('SELECT * FROM reports WHERE id = ?')
  const getPackageReports = database.prepare(`
    SELECT * FROM reports
    WHERE ecosystem = ? AND package_name = ?
    ORDER BY created_at DESC
    LIMIT ?
  `)
  const countReports = database.prepare('SELECT COUNT(*) AS count FROM reports')
  const countUniquePackages = database.prepare(`
    SELECT COUNT(DISTINCT ecosystem || ':' || package_name) AS count FROM reports
  `)
  const countVerdicts = database.prepare(`
    SELECT verdict, COUNT(*) AS count FROM reports GROUP BY verdict
  `)
  const listReports = database.prepare(`
    SELECT id, report_type, package_name, ecosystem, version, verdict,
      report_json, integrity_sha256, created_at
    FROM reports
    ORDER BY created_at DESC, id DESC
    LIMIT ? OFFSET ?
  `)
  const pruneReports = database.prepare(`
    DELETE FROM reports
    WHERE id NOT IN (
      SELECT id FROM reports ORDER BY created_at DESC, id DESC LIMIT ?
    )
  `)

  function decode(row) {
    if (!row) return null
    const report = JSON.parse(row.report_json)
    const verified = hashReport(row.report_json) === row.integrity_sha256
    return {
      ...report,
      reportId: row.id,
      reportType: row.report_type,
      reportCreatedAt: row.created_at,
      reportIntegrity: {
        algorithm: 'sha256',
        digest: row.integrity_sha256,
        verified,
      },
    }
  }

  return {
    record(report, { type = 'verification' } = {}) {
      if (!report || typeof report !== 'object' || Array.isArray(report)) {
        throw new TypeError('A structured report is required.')
      }
      const serializedReport = JSON.stringify(report)
      const reportId = randomUUID()
      const createdAt = new Date().toISOString()
      insertReport.run(
        reportId,
        type,
        String(report.package ?? report.packageName ?? 'dependency-tree'),
        String(report.ecosystem ?? 'mixed'),
        String(report.version ?? 'unspecified'),
        typeof report.verdict === 'string' ? report.verdict : null,
        serializedReport,
        hashReport(serializedReport),
        createdAt,
      )
      pruneReports.run(maxRows)
      return decode(getReport.get(reportId))
    },
    getById(reportId) {
      return decode(getReport.get(reportId))
    },
    get(ecosystem, packageName, limit = 20) {
      return getPackageReports.all(ecosystem, packageName, limit).map(decode)
    },
    list({ limit = 100, offset = 0 } = {}) {
      const verdictCounts = { ALLOW: 0, BLOCK: 0, NEEDS_REVIEW: 0 }
      for (const row of countVerdicts.all()) {
        if (row.verdict in verdictCounts) verdictCounts[row.verdict] = row.count
      }
      return {
        total: countReports.get().count,
        uniquePackages: countUniquePackages.get().count,
        verdictCounts,
        reports: listReports.all(limit, offset).map((row) => {
          const integrityVerified = hashReport(row.report_json) === row.integrity_sha256
          const report = integrityVerified ? JSON.parse(row.report_json) : null
          const vulnerabilityCount = row.report_type === 'dependency-tree'
            ? (Array.isArray(report?.dependencies) ? report.dependencies : []).reduce(
              (count, dependency) => count + (dependency?.advisories?.length ?? 0),
              0,
            )
            : Array.isArray(report?.vulnerabilities)
              ? report.vulnerabilities.length
              : null
          return {
            reportId: row.id,
            reportType: row.report_type,
            package: row.package_name,
            ecosystem: row.ecosystem,
            version: row.version,
            verdict: row.verdict,
            ...(typeof report?.analysisStatus === 'string'
              ? { analysisStatus: report.analysisStatus }
              : {}),
            reportCreatedAt: row.created_at,
            reportIntegrity: {
              algorithm: 'sha256',
              digest: row.integrity_sha256,
              verified: integrityVerified,
            },
            ...(vulnerabilityCount !== null
              ? { vulnerabilityCount }
              : {}),
          }
        }),
      }
    },
    close() {
      database.close()
    },
  }
}
