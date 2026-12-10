import { createServer } from 'node:http'
import { pathToFileURL } from 'node:url'
import { createManagerFromEnvironment, createService } from './service.js'

export async function startSandboxManager(env = process.env) {
  const { manager, token, config } = createManagerFromEnvironment(env)
  await manager.initialize()
  const server = createServer(createService({ manager, token }))
  server.headersTimeout = 10000
  server.requestTimeout = 20000
  server.keepAliveTimeout = 5000
  server.maxHeadersCount = 50
  server.maxRequestsPerSocket = 100
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(config.port, '0.0.0.0', resolve)
  })

  let stopping = false
  const shutdown = async () => {
    if (stopping) return
    stopping = true
    await manager.close()
    await new Promise((resolve) => server.close(resolve))
  }
  process.once('SIGTERM', shutdown)
  process.once('SIGINT', shutdown)
  return { server, manager, shutdown }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startSandboxManager().then(({ server }) => {
    console.info(`Authenticated sandbox manager listening on port ${server.address().port}.`)
  }).catch((error) => {
    console.error(`Sandbox manager startup failed: ${error.message}`)
    process.exitCode = 1
  })
}
