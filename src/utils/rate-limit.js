export function createRateLimiter({ windowMs = 60_000, max = 30 } = {}) {
  const clients = new Map()
  return function rateLimit(req, res, next) {
    const now = Date.now()
    const key = req.ip ?? req.socket.remoteAddress ?? 'unknown'
    let client = clients.get(key)
    if (!client || client.resetAt <= now) {
      client = { count: 0, resetAt: now + windowMs }
      clients.set(key, client)
    }
    client.count += 1

    if (clients.size > 1_000) {
      for (const [clientKey, entry] of clients) {
        if (entry.resetAt <= now) clients.delete(clientKey)
      }
    }

    res.set('RateLimit-Limit', String(max))
    res.set('RateLimit-Remaining', String(Math.max(0, max - client.count)))
    res.set('RateLimit-Reset', String(Math.ceil(client.resetAt / 1_000)))
    if (client.count > max) {
      return res.status(429).json({ error: 'Rate limit exceeded. Try again later.' })
    }
    return next()
  }
}
