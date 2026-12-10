import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const root = new URL('../', import.meta.url)

async function readProjectFile(relativePath) {
  return readFile(new URL(relativePath, root), 'utf8')
}

function serviceBlock(compose, serviceName, nextServiceName) {
  const startMatch = new RegExp(`^  ${serviceName}:`, 'm').exec(compose)
  assert.ok(startMatch, `${serviceName} service exists`)
  const endMatch = new RegExp(`^  ${nextServiceName}:`, 'm')
    .exec(compose.slice(startMatch.index + startMatch[0].length))
  assert.ok(endMatch, `${nextServiceName} service exists`)
  return compose.slice(
    startMatch.index,
    startMatch.index + startMatch[0].length + endMatch.index,
  )
}

test('worker has no API secrets, host bind mounts, or Docker socket mounts', async () => {
  const compose = await readProjectFile('docker-compose.yml')
  const worker = serviceBlock(compose, 'verification-worker', 'egress-proxy')

  assert.doesNotMatch(worker, /GOOGLE_API_KEY|GEMINI_API_KEY/)
  assert.doesNotMatch(worker, /docker\.sock|volumes:/)
  assert.match(worker, /read_only:\s*true/)
  assert.match(worker, /pids_limit:\s*64/)
  assert.match(worker, /mem_limit:\s*512m/)
  assert.match(worker, /cap_drop:\s*\n\s+- ALL/)
  assert.match(worker, /no-new-privileges:true/)
  assert.match(worker, /\/tmp:rw,noexec,nosuid,nodev/)
  assert.match(worker, /networks:\s*\r?\n\s+- app-private\s*\r?\n\s+- worker-proxy/)
  assert.doesNotMatch(worker, /api-egress|worker-egress/)
  const workerDockerfile = await readProjectFile('verification-worker/Dockerfile')
  assert.match(workerDockerfile, /^USER node$/m)
  assert.doesNotMatch(workerDockerfile, /\/var\/run\/docker\.sock|\/app\s*:/)
})

test('worker networking is private and egress goes through the allowlisted proxy', async () => {
  const compose = await readProjectFile('docker-compose.yml')
  const worker = serviceBlock(compose, 'verification-worker', 'egress-proxy')
  const networksStart = /^networks:\r?\n/m.exec(compose)
  assert.ok(networksStart)
  const networks = compose.slice(networksStart.index)
  const allowlist = await readProjectFile('egress-proxy/src/allowlist.js')

  assert.match(worker, /HTTPS_PROXY:\s*http:\/\/egress-proxy:3128/)
  assert.match(networks, /app-private:\s*\r?\n\s+internal:\s*true/)
  assert.match(networks, /worker-proxy:\s*\r?\n\s+internal:\s*true/)
  assert.match(allowlist, /registry\.npmjs\.org/)
  assert.match(allowlist, /pypi\.org/)
  assert.match(allowlist, /files\.pythonhosted\.org/)
  assert.match(allowlist, /api\.osv\.dev/)
  assert.match(allowlist, /api\.github\.com/)
  assert.doesNotMatch(allowlist, /0\.0\.0\.0|\.example/)
  const dockerignore = await readProjectFile('.dockerignore')
  assert.match(dockerignore, /^\.env$/m)
  assert.match(dockerignore, /^\*\.tgz$/m)

  const proxyDockerfile = await readProjectFile('egress-proxy/Dockerfile')
  assert.match(proxyDockerfile, /COPY .* src \.\/src/)
  assert.match(proxyDockerfile, /CMD \["node",\s*"src\/server\.js"\]/)
})

test('MCP is authenticated, loopback-published, isolated from Gemini, and shares only report storage', async () => {
  const compose = await readProjectFile('docker-compose.yml')
  const mcpStart = /^  mcp:/m.exec(compose)
  const managerStart = /^  sandbox-manager:/m.exec(compose)
  const networksStart = /^networks:/m.exec(compose)
  assert.ok(mcpStart)
  assert.ok(managerStart)
  assert.ok(networksStart)
  const mcp = compose.slice(mcpStart.index, managerStart.index)

  assert.match(mcp, /MCP_BEARER_TOKEN/)
  assert.match(mcp, /127\.0\.0\.1:\$\{MCP_PORT/)
  assert.match(mcp, /security-reports:\/data/)
  assert.match(mcp, /- app-private/)
  assert.match(mcp, /- mcp-host/)
  assert.doesNotMatch(mcp, /GOOGLE_API_KEY|GEMINI_API_KEY|docker\.sock/)
  assert.match(mcp, /read_only:\s*true/)
  assert.match(mcp, /pids_limit:\s*64/)
  assert.match(mcp, /mem_limit:\s*384m/)
  assert.match(mcp, /cap_drop:\s*\n\s+- ALL/)
  assert.match(mcp, /no-new-privileges:true/)
  assert.match(compose, /mcp-host:\s*\r?\n\s+driver:\s*bridge/)

  const manager = compose.slice(managerStart.index, networksStart.index)
  assert.match(manager, /\/var\/run\/docker\.sock/)
  assert.match(manager, /user:\s*"1000:1000"/)
  assert.match(manager, /group_add:\s*\r?\n\s+- "0"/)
  assert.doesNotMatch(manager, /GOOGLE_API_KEY|GEMINI_API_KEY/)
  assert.match(manager, /read_only:\s*true/)
  assert.match(manager, /pids_limit:\s*64/)
  assert.match(manager, /mem_limit:\s*512m/)
  assert.match(manager, /cap_drop:\s*\n\s+- ALL/)
  assert.match(manager, /no-new-privileges:true/)
  assert.match(manager, /PORT:\s*"7003"/)
  const managerDockerfile = await readProjectFile('sandbox-manager/Dockerfile')
  assert.match(managerDockerfile, /^USER node$/m)
  assert.match(managerDockerfile, /sandbox-manager\/service\.js/)
})

test('API worker client never fetches package registry URLs itself', async () => {
  const apiClient = await readProjectFile('src/services/verification-worker-client.js')
  const config = await readProjectFile('src/config/env.js')
  assert.match(config, /http:\/\/verification-worker:7001/)
  assert.match(apiClient, /'verify'/)
  assert.match(apiClient, /'inspect'/)
  assert.doesNotMatch(apiClient, /registry\.npmjs\.org|pypi\.org\/pypi|api\.osv\.dev/)
})
