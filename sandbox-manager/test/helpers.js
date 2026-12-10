import { gzipSync } from 'node:zlib'

export function makeTarGzip(files) {
  const entries = []
  for (const [name, contentValue] of Object.entries(files)) {
    const content = Buffer.from(contentValue)
    const header = Buffer.alloc(512)
    header.write(name, 0, 100, 'utf8')
    header.write('0000644\0', 100, 8, 'ascii')
    header.write('0001000\0', 108, 8, 'ascii')
    header.write('0001000\0', 116, 8, 'ascii')
    header.write(`${content.length.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii')
    header.write('00000000000\0', 136, 12, 'ascii')
    header.fill(0x20, 148, 156)
    header[156] = 48
    header.write('ustar\0', 257, 6, 'ascii')
    header.write('00', 263, 2, 'ascii')
    let checksum = 0
    for (const byte of header) checksum += byte
    header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii')
    entries.push(header, content)
    const padding = (512 - (content.length % 512)) % 512
    if (padding) entries.push(Buffer.alloc(padding))
  }
  entries.push(Buffer.alloc(1024))
  return gzipSync(Buffer.concat(entries))
}

export function validInput(overrides = {}) {
  return {
    packageName: 'example-package',
    ecosystem: 'npm',
    version: '1.2.3',
    reason: 'EXPLICIT_ANALYST_REQUEST',
    profile: 'STATIC_INSPECTION',
    ...overrides,
  }
}

export function managerConfig(overrides = {}) {
  return {
    concurrency: 1,
    maxQueue: 5,
    jobTimeoutMs: 2000,
    maxJobs: 20,
    ...overrides,
  }
}

export async function waitFor(predicate, timeoutMs = 1500) {
  const end = Date.now() + timeoutMs
  while (Date.now() < end) {
    const result = await predicate()
    if (result) return result
    await new Promise((resolve) => setTimeout(resolve, 5))
  }
  throw new Error('Timed out waiting for expected state.')
}
