import { request as httpRequest } from 'node:http'

const API_VERSION = 'v1.41'
const MAX_RESPONSE_BYTES = 1024 * 1024
const MAX_CAPTURE_BYTES = 64 * 1024
const MAX_FRAME_BYTES = 32 * 1024 * 1024
const MANAGED_LABEL = 'slopsquat.sandbox-manager'

const PROFILE_SCRIPTS = Object.freeze({
  INSTALL_BEHAVIOUR:
    `cd /tmp && cat > package.tgz && npm install --foreground-scripts --no-audit --no-fund --no-save ./package.tgz`,
  IMPORT_SMOKE_TEST:
    `cd /tmp && cat > package.tgz && npm install --ignore-scripts --no-audit --no-fund --no-save ./package.tgz && node --input-type=module -e 'await import(process.env.PACKAGE_NAME)'`,
})

export function isImmutableImageReference(image) {
  return typeof image === 'string' &&
    (/^sha256:[a-f0-9]{64}$/.test(image) ||
      /^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$/.test(image))
}

function commandFor(profile, timeoutSeconds) {
  const script = PROFILE_SCRIPTS[profile]
  if (!script) throw new TypeError('A fixed supported dynamic profile is required.')
  return ['-k', '2', `${timeoutSeconds}s`, '/bin/sh', '-c', script]
}

export function buildContainerConfig({ image, jobId, packageName, profile, timeoutSeconds }) {
  if (!isImmutableImageReference(image)) {
    throw new TypeError('SANDBOX_IMAGE must be a preconfigured immutable image digest reference.')
  }
  if (!/^[a-f0-9]{32}$/.test(jobId)) throw new TypeError('Invalid internal job identifier.')
  if (typeof packageName !== 'string' || !/^[A-Za-z0-9@._/~+-]+$/.test(packageName)) {
    throw new TypeError('Invalid validated package name.')
  }
  const command = commandFor(profile, timeoutSeconds)
  return {
    Image: image,
    Entrypoint: ['timeout'],
    Cmd: command,
    User: '1000:1000',
    WorkingDir: '/tmp',
    Env: [
      'HOME=/tmp',
      'TMPDIR=/tmp',
      'npm_config_cache=/tmp/npm-cache',
      'npm_config_offline=true',
      `PACKAGE_NAME=${packageName}`,
    ],
    Labels: {
      [MANAGED_LABEL]: 'true',
      'slopsquat.sandbox-manager.job': jobId,
    },
    OpenStdin: true,
    StdinOnce: true,
    AttachStdin: true,
    AttachStdout: true,
    AttachStderr: true,
    Tty: false,
    StopTimeout: 2,
    HostConfig: {
      AutoRemove: true,
      NetworkMode: 'none',
      ReadonlyRootfs: true,
      Binds: [],
      Mounts: [],
      CapDrop: ['ALL'],
      SecurityOpt: ['no-new-privileges:true'],
      PidsLimit: 64,
      Memory: 536870912,
      MemorySwap: 536870912,
      NanoCpus: 500000000,
      Tmpfs: {
        '/tmp': 'rw,noexec,nosuid,nodev,size=67108864,mode=1777',
      },
    },
    Volumes: {},
  }
}

function parseDockerFrameParser(onText, onError) {
  let pending = Buffer.alloc(0)
  let remaining = 0
  let stream = 0
  return (chunk) => {
    pending = pending.length ? Buffer.concat([pending, chunk]) : chunk
    while (true) {
      if (remaining === 0) {
        if (pending.length < 8) return
        stream = pending[0]
        remaining = pending.readUInt32BE(4)
        pending = pending.subarray(8)
        if (stream > 2 || remaining > MAX_FRAME_BYTES) {
          onError(new Error('Docker attach returned an invalid or oversized frame.'))
          return
        }
        if (remaining === 0) continue
      }
      if (!pending.length) return
      const length = Math.min(remaining, pending.length)
      if (stream === 1 || stream === 2) onText(pending.subarray(0, length))
      remaining -= length
      pending = pending.subarray(length)
    }
  }
}

export class DockerEngine {
  constructor({ socketPath = process.env.DOCKER_SOCKET || '/var/run/docker.sock',
    apiVersion = API_VERSION } = {}) {
    this.socketPath = socketPath
    this.apiPrefix = `/${apiVersion}`
  }

  request(method, path, body, { signal, allowedStatuses = [200], timeoutMs = 15000 } = {}) {
    return new Promise((resolve, reject) => {
      const payload = body === undefined ? null : Buffer.from(JSON.stringify(body))
      const headers = payload
        ? { 'content-type': 'application/json', 'content-length': payload.length }
        : {}
      let settled = false
      const finish = (error, value) => {
        if (settled) return
        settled = true
        if (signal && abortRequest) signal.removeEventListener('abort', abortRequest)
        if (error) reject(error)
        else resolve(value)
      }
      let abortRequest
      const request = httpRequest({
        socketPath: this.socketPath,
        method,
        path: `${this.apiPrefix}${path}`,
        headers,
      }, (response) => {
        const chunks = []
        let total = 0
        response.on('data', (chunk) => {
          total += chunk.length
          if (total > MAX_RESPONSE_BYTES) {
            response.destroy(new Error('Docker Engine response exceeded its size limit.'))
            return
          }
          chunks.push(chunk)
        })
        response.once('error', (error) => finish(error))
        response.once('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          if (!allowedStatuses.includes(response.statusCode)) {
            finish(new Error(`Docker Engine returned HTTP ${response.statusCode}: ${text.slice(0, 500)}`))
            return
          }
          if (!text) {
            finish(null, null)
            return
          }
          try {
            finish(null, JSON.parse(text))
          } catch {
            finish(new Error('Docker Engine returned invalid JSON.'))
          }
        })
      })
      request.setTimeout(timeoutMs, () => request.destroy(new Error('Docker Engine request timed out.')))
      request.once('error', (error) => finish(error))
      if (signal) {
        abortRequest = () => request.destroy(signal.reason || new Error('Request aborted.'))
        if (signal.aborted) abortRequest()
        else signal.addEventListener('abort', abortRequest, { once: true })
      }
      if (payload) request.write(payload)
      request.end()
    })
  }

  async createContainer(options, signal) {
    const config = buildContainerConfig(options)
    const imageInfo = await this.request(
      'GET',
      `/images/${encodeURIComponent(options.image)}/json`,
      undefined,
      { signal },
    )
    const declaredVolumes = imageInfo?.Config?.Volumes
    if (declaredVolumes && Object.keys(declaredVolumes).length) {
      throw new Error('Configured sandbox image declares volumes; no-mount isolation cannot be guaranteed.')
    }
    const name = `ssm-${options.jobId}`
    const result = await this.request(
      'POST',
      `/containers/create?name=${encodeURIComponent(name)}`,
      config,
      { signal, allowedStatuses: [201] },
    )
    if (!result?.Id || !/^[a-f0-9]{12,64}$/i.test(result.Id)) {
      throw new Error('Docker Engine did not return a valid container identifier.')
    }
    return result.Id
  }

  startContainer(containerId, signal) {
    return this.request('POST', `/containers/${encodeURIComponent(containerId)}/start`, undefined, {
      signal,
      allowedStatuses: [204],
    })
  }

  waitContainer(containerId, signal) {
    return this.request('POST', `/containers/${encodeURIComponent(containerId)}/wait?condition=not-running`, undefined, {
      signal,
      allowedStatuses: [200],
      timeoutMs: 330000,
    })
  }

  async attachInputAndCollect(containerId, artifact, signal) {
    if (!Buffer.isBuffer(artifact)) throw new TypeError('A verified in-memory artifact buffer is required.')
    return new Promise((resolve, reject) => {
      let output = Buffer.alloc(0)
      let truncated = false
      let settled = false
      let upgraded = false
      let abortOperation
      const finish = (error) => {
        if (settled) return
        settled = true
        if (signal && abortOperation) signal.removeEventListener('abort', abortOperation)
        if (error) reject(error)
        else resolve({ output: output.toString('utf8'), truncated })
      }
      const capture = (bytes) => {
        const remaining = MAX_CAPTURE_BYTES - output.length
        if (remaining > 0) output = Buffer.concat([output, bytes.subarray(0, remaining)])
        if (bytes.length > remaining) truncated = true
      }
      const parseFrame = parseDockerFrameParser(capture, (error) => {
        socket.destroy(error)
      })
      const request = httpRequest({
        socketPath: this.socketPath,
        method: 'POST',
        path: `${this.apiPrefix}/containers/${encodeURIComponent(containerId)}/attach?stream=1&stdin=1&stdout=1&stderr=1`,
        headers: { Connection: 'Upgrade', Upgrade: 'tcp' },
      })
      let socket
      request.once('upgrade', (_response, upgradedSocket, head) => {
        upgraded = true
        socket = upgradedSocket
        if (head.length) parseFrame(head)
        socket.on('data', parseFrame)
        socket.once('error', finish)
        socket.once('close', () => finish())
        if (signal?.aborted) {
          socket.destroy(signal.reason || new Error('Request aborted.'))
          return
        }
        socket.end(artifact)
      })
      request.once('response', (response) => {
        response.resume()
        finish(new Error(`Docker Engine attach returned HTTP ${response.statusCode}.`))
      })
      request.once('error', (error) => finish(error))
      request.setTimeout(15000, () => request.destroy(new Error('Docker Engine attach timed out.')))
      if (signal) {
        if (signal.aborted) request.destroy(signal.reason || new Error('Request aborted.'))
        else {
          abortOperation = () => {
          if (socket) socket.destroy(signal.reason || new Error('Request aborted.'))
          else request.destroy(signal.reason || new Error('Request aborted.'))
          }
          signal.addEventListener('abort', abortOperation, { once: true })
        }
      }
      request.end()
      request.once('close', () => {
        if (!upgraded && !settled) finish(new Error('Docker Engine attach closed before connecting.'))
      })
    })
  }

  async removeContainer(containerId) {
    if (!containerId || !/^[a-f0-9]{12,64}$/i.test(containerId)) return
    try {
      await this.request('DELETE', `/containers/${encodeURIComponent(containerId)}?force=1&v=1`, undefined, {
        allowedStatuses: [204, 404],
      })
    } catch (error) {
      if (!/HTTP 409: .*removal of container .* is already in progress/s.test(String(error.message))) {
        throw error
      }
    }
  }

  async listManagedContainers() {
    const filters = encodeURIComponent(JSON.stringify({
      label: [`${MANAGED_LABEL}=true`],
    }))
    const result = await this.request('GET', `/containers/json?all=1&filters=${filters}`)
    if (!Array.isArray(result)) throw new Error('Docker Engine returned an invalid container list.')
    return result.map(({ Id }) => Id).filter((id) => /^[a-f0-9]{12,64}$/i.test(id || ''))
  }

  async cleanupManagedContainers() {
    const containers = await this.listManagedContainers()
    await Promise.all(containers.map((id) => this.removeContainer(id)))
    return containers.length
  }
}

export const sandboxContainerLimits = Object.freeze({
  user: '1000:1000',
  memoryBytes: 536870912,
  cpuQuota: 50000,
  pids: 64,
  tmpfsBytes: 67108864,
  network: 'none',
})
