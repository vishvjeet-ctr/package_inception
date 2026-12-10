import { randomUUID, timingSafeEqual } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import express from 'express'
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js'
import { createVerificationHistory } from '../routes/package.routes.js'
import { env } from '../config/env.js'
import { createMcpServer } from './server.js'

export function isValidMcpBearerToken(authorization, expectedToken) {
  if (typeof authorization !== 'string' || !authorization.startsWith('Bearer ')) return false
  const actual = Buffer.from(authorization.slice(7))
  const expected = Buffer.from(expectedToken)
  return actual.length === expected.length && timingSafeEqual(actual, expected)
}

export function createMcpHttpApp({
  token = env.mcpBearerToken,
  history,
  serverFactory = (dependencies) => createMcpServer(dependencies),
  sessionTimeoutMs = 30 * 60 * 1000,
  maxSessions = 100,
} = {}) {
  if (typeof token !== 'string' || !/^[A-Za-z0-9._~-]{32,256}$/.test(token)) {
    throw new Error('MCP_BEARER_TOKEN must be 32-256 URL-safe characters.')
  }
  const reportHistory = history ?? createVerificationHistory({ dbPath: env.reportDatabasePath })
  const app = express()
  const sessions = new Map()
  app.disable('x-powered-by')
  app.get('/health', (req, res) => res.json({ status: 'ok', transport: 'streamable-http' }))
  app.use('/mcp', (req, res, next) => {
    if (!isValidMcpBearerToken(req.headers.authorization, token)) {
      res.setHeader('WWW-Authenticate', 'Bearer')
      return res.status(401).json({ error: 'A valid MCP bearer token is required.' })
    }
    return next()
  })
  app.use('/mcp', express.json({ limit: '2mb' }))

  async function closeSession(sessionId) {
    const session = sessions.get(sessionId)
    if (!session) return
    sessions.delete(sessionId)
    clearTimeout(session.expiryTimer)
    await session.server.close()
  }

  function refreshExpiry(session) {
    clearTimeout(session.expiryTimer)
    session.lastUsedAt = Date.now()
    session.expiryTimer = setTimeout(() => {
      if (Date.now() - session.lastUsedAt >= sessionTimeoutMs) {
        closeSession(session.id).catch((error) => {
          console.error(`MCP session cleanup failed: ${error.message}`)
        })
      } else {
        refreshExpiry(session)
      }
    }, sessionTimeoutMs)
    session.expiryTimer.unref()
  }

  app.all('/mcp', async (req, res, next) => {
    const sessionId = req.headers['mcp-session-id']
    if (typeof sessionId === 'string') {
      const session = sessions.get(sessionId)
      if (!session) return res.status(404).json({ error: 'The MCP session does not exist or has expired.' })
      refreshExpiry(session)
      try {
        await session.transport.handleRequest(req, res, req.body)
        if (req.method === 'DELETE') {
          await closeSession(sessionId).catch((error) => {
            console.error(`MCP session cleanup failed: ${error.message}`)
          })
        }
      } catch (error) {
        return next(error)
      }
      return
    }

    if (req.method !== 'POST' || req.body?.method !== 'initialize') {
      return res.status(400).json({ error: 'A new MCP session must begin with an initialize request.' })
    }
    if (sessions.size >= maxSessions) {
      return res.status(503).json({ error: 'The MCP server has reached its active session limit.' })
    }

    const session = { id: null, server: null, transport: null, expiryTimer: null, lastUsedAt: 0 }
    session.server = serverFactory({ history: reportHistory })
    session.transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: randomUUID,
      onsessioninitialized(sessionId) {
        session.id = sessionId
        sessions.set(sessionId, session)
        refreshExpiry(session)
      },
    })
    try {
      await session.server.connect(session.transport)
      await session.transport.handleRequest(req, res, req.body)
    } catch (error) {
      if (session.id) {
        await closeSession(session.id).catch((cleanupError) => {
          console.error(`MCP session cleanup failed: ${cleanupError.message}`)
        })
      } else {
        await session.server.close().catch((cleanupError) => {
          console.error(`MCP server cleanup failed: ${cleanupError.message}`)
        })
      }
      return next(error)
    }
  })
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error)
    const status = error.status === 413 ? 413 : error.status === 400 ? 400 : 500
    console.error(`MCP HTTP request failed: ${error.message}`)
    return res.status(status).json({
      error: status === 413
        ? 'MCP request body exceeds the configured size limit.'
        : status === 400
          ? 'MCP request body is invalid.'
          : 'The MCP request could not be completed.',
    })
  })
  return app
}

export function startMcpHttpServer() {
  const port = Number.parseInt(process.env.MCP_PORT ?? '7002', 10)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('MCP_PORT must be an integer between 1 and 65535.')
  }
  return createMcpHttpApp().listen(port, '0.0.0.0', () => {
    console.info(`SlopSquat Streamable HTTP MCP server is listening on port ${port}.`)
  })
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    startMcpHttpServer()
  } catch (error) {
    console.error(`SlopSquat Streamable HTTP MCP startup failed: ${error.message}`)
    process.exitCode = 1
  }
}
