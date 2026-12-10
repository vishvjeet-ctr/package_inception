import http from 'node:http'
import net from 'node:net'
import { isApprovedConnectTarget } from './allowlist.js'

const port = 3128
const server = http.createServer((request, response) => {
  if (request.method === 'GET' && request.url === '/health') {
    response.writeHead(200, { 'content-type': 'application/json' })
    response.end('{"status":"ok"}')
    return
  }
  response.writeHead(405)
  response.end()
})

server.on('connect', (request, clientSocket, head) => {
  const separator = request.url.lastIndexOf(':')
  const hostname = request.url.slice(0, separator).toLowerCase()
  const targetPort = Number.parseInt(request.url.slice(separator + 1), 10)

  if (!isApprovedConnectTarget(request.url)) {
    clientSocket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
    return
  }

  const upstream = net.connect(targetPort, hostname)
  upstream.setTimeout(10_000, () => upstream.destroy(new Error('Egress connection timed out.')))
  upstream.once('connect', () => {
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    if (head.length) upstream.write(head)
    upstream.pipe(clientSocket)
    clientSocket.pipe(upstream)
  })
  upstream.once('error', () => {
    if (!clientSocket.destroyed) {
      clientSocket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n')
    }
  })
  clientSocket.once('error', () => upstream.destroy())
  clientSocket.once('close', () => upstream.destroy())
})

server.listen(port, '0.0.0.0', () => {
  console.info(`Restricted HTTPS egress proxy listening on port ${port}.`)
})
