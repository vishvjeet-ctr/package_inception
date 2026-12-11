import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { createReportStore } from '../src/services/report-store.js'

test('security reports persist in SQLite and expose a verifiable integrity digest', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'slopsquat-reports-'))
  const dbPath = join(directory, 'reports.sqlite')
  try {
    const firstStore = createReportStore({ dbPath })
    const stored = firstStore.record({
      package: 'express',
      ecosystem: 'npm',
      version: '5.0.0',
      verdict: 'NEEDS_REVIEW',
      evidence: [{ check: 'osv', detail: 'Advisory lookup completed.' }],
    })
    assert.equal(stored.reportIntegrity.verified, true)
    firstStore.close()

    const secondStore = createReportStore({ dbPath })
    const restored = secondStore.getById(stored.reportId)
    assert.equal(restored.package, 'express')
    assert.equal(restored.reportIntegrity.verified, true)
    assert.equal(secondStore.get('npm', 'express').length, 1)
    assert.deepEqual(secondStore.list({ limit: 1 }).reports[0], {
      reportId: stored.reportId,
      reportType: 'verification',
      package: 'express',
      ecosystem: 'npm',
      version: '5.0.0',
      verdict: 'NEEDS_REVIEW',
      reportCreatedAt: stored.reportCreatedAt,
      reportIntegrity: stored.reportIntegrity,
    })
    assert.equal(secondStore.list().uniquePackages, 1)
    assert.equal(secondStore.list().verdictCounts.NEEDS_REVIEW, 1)
    secondStore.close()

    const tamperDatabase = new DatabaseSync(dbPath)
    tamperDatabase.prepare('UPDATE reports SET report_json = ? WHERE id = ?').run(
      JSON.stringify({ package: 'forged' }),
      stored.reportId,
    )
    tamperDatabase.close()

    const verificationStore = createReportStore({ dbPath })
    assert.equal(verificationStore.getById(stored.reportId).reportIntegrity.verified, false)
    assert.equal(verificationStore.list({ limit: 1 }).reports[0].reportIntegrity.verified, false)
    verificationStore.close()
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})
