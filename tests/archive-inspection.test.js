import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { inspectPackageArchive } from '../verification-worker/src/archive-inspector.js'
import { runArchiveInspectionJob } from '../verification-worker/src/archive-job-runner.js'

const requireWorker = createRequire(new URL('../verification-worker/package.json', import.meta.url))
const tar = requireWorker('tar')

test('archive inspection checks registry integrity and reports source indicators without execution', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'slopsquat-archive-test-'))
  try {
    const packageDirectory = join(directory, 'package')
    await mkdir(packageDirectory)
    await mkdir(join(packageDirectory, 'lib'))
    await writeFile(join(packageDirectory, 'lib', 'index.js'), 'const secret = process.env.KEY; eval(secret)')
    const archivePath = join(directory, 'fixture.tgz')
    await tar.c({ cwd: directory, file: archivePath, gzip: true }, ['package'])
    const archive = await readFile(archivePath)
    const integrity = `sha512-${createHash('sha512').update(archive).digest('base64')}`
    const jobDirectory = join(directory, 'job')
    await mkdir(jobDirectory)

    const report = await inspectPackageArchive({
      packageName: 'example',
      version: 'latest',
      ecosystem: 'npm',
    }, {
      jobDirectory,
      fetchImpl: async (url) => {
        if (url === 'https://registry.npmjs.org/example') {
          return new Response(JSON.stringify({ 'dist-tags': { latest: '1.2.3' } }))
        }
        if (url === 'https://registry.npmjs.org/example/1.2.3') {
          return new Response(JSON.stringify({
            dist: {
              tarball: 'https://registry.npmjs.org/example/-/example-1.2.3.tgz',
              integrity,
            },
          }))
        }
        if (url === 'https://registry.npmjs.org/example/-/example-1.2.3.tgz') {
          return new Response(archive)
        }
        throw new Error(`Unexpected destination: ${url}`)
      },
    })

    assert.equal(report.version, '1.2.3')
    assert.equal(report.checks.archiveIntegrity, 'PASSED')
    assert.equal(report.verdict, 'NEEDS_REVIEW')
    assert.ok(report.findings.some(({ type }) => type === 'dynamic-code-evaluation'))
    assert.ok(report.findings.some(({ type }) => type === 'environment-access'))
    assert.equal(report.archive.sha256, createHash('sha256').update(archive).digest('hex'))
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('archive inspection refuses metadata URLs outside the fixed registry hosts', async () => {
  let requestedArchive = false
  const report = await inspectPackageArchive({
    packageName: 'example',
    version: '1.0.0',
    ecosystem: 'npm',
  }, {
    jobDirectory: tmpdir(),
    fetchImpl: async (url) => {
      if (url === 'https://registry.npmjs.org/example') {
        return new Response(JSON.stringify({ 'dist-tags': { latest: '1.0.0' } }))
      }
      if (url === 'https://registry.npmjs.org/example/1.0.0') {
        return new Response(JSON.stringify({
          dist: { tarball: 'https://attacker.example/file.tgz', integrity: 'sha512-invalid' },
        }))
      }
      requestedArchive = true
      throw new Error('Unapproved URL must not be fetched.')
    },
  })
  assert.equal(report.checks.archiveIntegrity, 'NOT_RUN')
  assert.equal(requestedArchive, false)
})

test('archive inspection job removes its temporary request data', async () => {
  const parent = await mkdtemp(join(tmpdir(), 'slopsquat-archive-job-'))
  try {
    const report = await runArchiveInspectionJob({
      packageName: 'example',
      version: '1.0.0',
      ecosystem: 'npm',
    }, {
      tmpRoot: parent,
      inspector: async (_input, { jobDirectory }) => {
        await writeFile(join(jobDirectory, 'artifact.bin'), 'static data')
        return { package: 'example', verdict: 'NEEDS_REVIEW' }
      },
    })
    assert.equal(report.verdict, 'NEEDS_REVIEW')
    assert.deepEqual(await readdir(parent), [])
  } finally {
    await rm(parent, { recursive: true, force: true })
  }
})
