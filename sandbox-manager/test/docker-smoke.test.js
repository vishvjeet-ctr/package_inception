import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { DockerEngine, isImmutableImageReference } from '../docker-engine.js'
import { SandboxManager } from '../service.js'
import { managerConfig, makeTarGzip, waitFor, validInput } from './helpers.js'

const enabled = process.env.RUN_SANDBOX_MANAGER_DOCKER_SMOKE === '1' &&
  isImmutableImageReference(process.env.SANDBOX_IMAGE)

test('benign npm lifecycle fixture runs only in an explicitly enabled disposable container', {
  skip: !enabled,
  timeout: 60000,
}, async () => {
  const archive = makeTarGzip({
    'package/package.json': JSON.stringify({
      name: 'sandbox-manager-smoke',
      version: '1.0.0',
      scripts: {
        postinstall: `node -e "console.log('benign sandbox manager smoke')"`,
      },
    }),
  })
  const engine = new DockerEngine({ socketPath: process.env.DOCKER_SOCKET || '/var/run/docker.sock' })
  const manager = new SandboxManager({
    config: managerConfig({ jobTimeoutMs: 30000, maxQueue: 1 }),
    engine,
    image: process.env.SANDBOX_IMAGE,
    registry: {
      httpsProxy: 'http://smoke-test.invalid',
      async fetchArtifact() {
        return {
          archive,
          sha256: createHash('sha256').update(archive).digest('hex'),
          artifactHost: 'registry.npmjs.org',
          registryUrl: 'fixed benign fixture',
        }
      },
    },
  })
  await manager.initialize()
  const accepted = manager.submit(validInput({
    packageName: 'sandbox-manager-smoke',
    version: '1.0.0',
    profile: 'INSTALL_BEHAVIOUR',
  }))
  await waitFor(() => {
    const job = manager.get(accepted.jobId)
    return job && ['COMPLETED', 'FAILED', 'TIMED_OUT'].includes(job.status) ? job : null
  }, 40000)
  const completedJob = manager.get(accepted.jobId)
  const report = manager.getReport(accepted.jobId)
  assert.equal(completedJob.status, 'COMPLETED', JSON.stringify({ job: completedJob, report }, null, 2))
  assert.equal(report.verdict, 'NEEDS_REVIEW')
  assert.equal(report.observations.profileResult, 'PASSED')
  assert.match(report.observations.output, /benign sandbox manager smoke/)
  assert.notEqual(report.observations.cleanup, 'FAILED')
  await waitFor(async () => (await engine.listManagedContainers()).length === 0, 10000)
  await manager.close()
})
