import test from 'node:test'
import assert from 'node:assert/strict'
import { createApp } from '../src/server.js'

test('MCP onboarding page and its assets are served by the API', async (context) => {
  const app = createApp({
    agent: null,
    history: {
      record: (report) => report,
      get: () => [],
      getById: () => null,
    },
    verifier: async () => ({}),
    policyChecker: async () => ({}),
    sandboxManager: {
      listJobs: async () => ({ jobs: [], total: 0 }),
      createJob: async () => ({}),
      getJob: async () => ({}),
      getReport: async () => ({}),
      cancelJob: async () => ({}),
    },
  })
  const server = app.listen(0, '127.0.0.1')
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve())
  }))

  await new Promise((resolve) => server.once('listening', resolve))
  const origin = `http://127.0.0.1:${server.address().port}`

  const page = await fetch(origin)
  const html = await page.text()
  assert.equal(page.status, 200)
  assert.match(html, /Bring package security/)
  assert.match(html, /copy-endpoint/)

  const script = await fetch(`${origin}/app.js`)
  const javascript = await script.text()
  assert.equal(script.status, 200)
  assert.match(javascript, /mcpConfig/)
  assert.match(javascript, /MCP_BEARER_TOKEN/)
  assert.match(javascript, /\/api\/packages\/dependency-tree/)
  assert.match(html, /Security scans/)

  const stylesheet = await fetch(`${origin}/styles.css`)
  assert.equal(stylesheet.status, 200)
})
