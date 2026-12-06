import { createServer as createHttpServer, request as httpRequest, type Server as HttpServer } from "node:http"
import { createServer as createNetServer, connect, type Server as NetServer } from "node:net"
import { spawn } from "node:child_process"
import { randomUUID } from "node:crypto"
import { appendFile, mkdir, unlink } from "node:fs/promises"
import { dirname } from "node:path"
import { fileURLToPath } from "node:url"

export interface EgressOptions {
  /** Unix socket path when using the socket transport. */
  socketPath?: string
  /** TCP port when using the TCP transport; 0 picks a free port. */
  port?: number
  /** TCP bind address, default `0.0.0.0`. */
  host?: string
  /** Hosts the Ticket may reach. Empty means deny everything. */
  allow: readonly string[]
  /** Optional JSONL audit path. */
  auditPath?: string
}

export interface EgressRecord {
  at: string
  host: string
  port: number
  method: string
  allowed: boolean
  code?: string
}

function hostAllowed(host: string, allow: readonly string[]): boolean {
  const normalized = host.toLowerCase().replace(/\.$/, "")
  return allow.some((entry) => {
    const allowed = entry.toLowerCase().replace(/\.$/, "")
    return normalized === allowed || normalized.endsWith(`.${allowed}`)
  })
}

async function audit(path: string | undefined, record: EgressRecord): Promise<void> {
  if (!path) return
  await mkdir(dirname(path), { recursive: true })
  await appendFile(path, `${JSON.stringify(record)}\n`)
}

function splitHostPort(value: string, fallback: number): { host: string; port: number } | null {
  const trimmed = value.trim()
  if (trimmed.length === 0) return null
  const match = trimmed.match(/^\[([^\]]+)\](?::(\d+))?$/) ?? trimmed.match(/^([^:]+)(?::(\d+))?$/)
  if (!match) return null
  return { host: match[1]!, port: Number(match[2] ?? fallback) }
}

function createProxy(options: EgressOptions): HttpServer {
  const server = createHttpServer((request, response) => {
    let parsed: URL
    try {
      parsed = new URL(request.url ?? "")
    } catch {
      response.writeHead(400).end("bad target\n")
      return
    }
    const allowed = hostAllowed(parsed.hostname, options.allow)
    void audit(options.auditPath, {
      at: new Date().toISOString(),
      host: parsed.hostname,
      port: Number(parsed.port || 80),
      method: request.method ?? "GET",
      allowed,
    })
    if (!allowed) {
      response.writeHead(403).end("cc-egress denied\n")
      return
    }
    const upstream = httpRequest({
      host: parsed.hostname,
      port: Number(parsed.port || 80),
      path: `${parsed.pathname}${parsed.search}`,
      method: request.method,
      headers: request.headers,
    }, (upstreamResponse) => {
      response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers)
      upstreamResponse.pipe(response)
    })
    upstream.on("error", () => response.writeHead(502).end("cc-egress upstream\n"))
    request.pipe(upstream)
  })

  server.on("connect", (request, client, head) => {
    const parsed = splitHostPort(request.url ?? "", 443)
    if (!parsed) {
      client.end("HTTP/1.1 400 Bad Request\r\n\r\n")
      return
    }
    const allowed = hostAllowed(parsed.host, options.allow)
    void audit(options.auditPath, {
      at: new Date().toISOString(),
      host: parsed.host,
      port: parsed.port,
      method: "CONNECT",
      allowed,
    })
    if (!allowed) {
      client.end("HTTP/1.1 403 Forbidden\r\n\r\n")
      return
    }
    const upstream = connect(parsed.port, parsed.host, () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n")
      if (head.length > 0) upstream.write(head)
      client.pipe(upstream).pipe(client)
    })
    upstream.on("error", () => client.end("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
    client.on("error", () => upstream.destroy())
  })

  return server
}

/**
 * A broker-only HTTP(S) egress proxy on a Unix socket.
 *
 * The task container has no route to the outside; its only path is this socket.
 * `CONNECT` is allowlisted by host and then tunnelled; plain HTTP is forwarded.
 * The proxy runs in the trusted host process, so raw sockets inside the task
 * have no route at all.
 */
export async function startEgressProxy(options: EgressOptions & { socketPath: string }): Promise<{ http: HttpServer; net: NetServer; close: () => Promise<void> }> {
  await mkdir(dirname(options.socketPath), { recursive: true })
  await unlink(options.socketPath).catch(() => undefined)
  const http = createProxy(options)
  const net = createNetServer((socket) => http.emit("connection", socket))
  await new Promise<void>((resolve) => net.listen(options.socketPath, resolve))
  return {
    http,
    net,
    close: async () => {
      await new Promise<void>((resolve) => net.close(() => resolve()))
      http.close()
      await unlink(options.socketPath).catch(() => undefined)
    },
  }
}

/**
 * The TCP transport. Docker Desktop does not bridge Unix sockets into the VM,
 * so macOS uses a loopback-reachable host TCP port plus in-container iptables
 * that allow only that one host/port.
 */
export async function startEgressProxyTcp(options: EgressOptions): Promise<{ server: HttpServer; port: number; close: () => Promise<void> }> {
  const server = createProxy(options)
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(options.port ?? 0, options.host ?? "0.0.0.0", () => resolve())
  })
  const address = server.address()
  const port = typeof address === "object" && address !== null ? address.port : 0
  return {
    server,
    port,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()))
    },
  }
}

export interface EgressSidecarOptions {
  allow: readonly string[]
  /** Host directory where the sidecar writes `egress.jsonl`. */
  auditDir: string
  image?: string
  name?: string
  network?: string
}

export interface EgressSidecar {
  network: string
  container: string
  proxyHost: string
  proxyPort: number
  auditPath: string
  close: () => Promise<void>
}

function docker(args: readonly string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn("docker", [...args], { stdio: ["ignore", "pipe", "pipe"] })
    let stdout = ""
    let stderr = ""
    child.stdout.setEncoding("utf8")
    child.stderr.setEncoding("utf8")
    child.stdout.on("data", (chunk: string) => { stdout += chunk })
    child.stderr.on("data", (chunk: string) => { stderr += chunk })
    child.on("error", reject)
    child.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }))
  })
}

async function waitForProxy(container: string): Promise<void> {
  const probe = "const net=require('node:net');const c=net.connect(3128,'127.0.0.1',()=>{console.log('up');c.end()});c.on('error',()=>process.exit(1))"
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const result = await docker(["exec", container, "node", "-e", probe]).catch(() => null)
    if (result?.code === 0) return
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
  throw new Error("egress sidecar did not start")
}

/**
 * Run the egress proxy in a trusted sidecar container.
 *
 * The sidecar has two networks: an internal network shared with the task and
 * the default bridge for outbound traffic. The task only joins the internal
 * network, so its only reachable peer is the proxy; no iptables, no host socket
 * mount, and no route to the internet. This is the portable transport for
 * Docker Desktop, where Unix sockets are not bridged into the VM.
 */
export async function startEgressSidecar(options: EgressSidecarOptions): Promise<EgressSidecar> {
  const id = randomUUID().slice(0, 8)
  const network = options.network ?? `cc-egress-net-${id}`
  const container = options.name ?? `cc-egress-proxy-${id}`
  const image = options.image ?? "node:24-bookworm-slim"
  const auditPath = `${options.auditDir.replace(/\/$/, "")}/egress.jsonl`
  const script = fileURLToPath(new URL("./proxy.mjs", import.meta.url))
  await mkdir(options.auditDir, { recursive: true })
  await docker(["rm", "-f", container]).catch(() => undefined)
  await docker(["network", "rm", network]).catch(() => undefined)
  const created = await docker(["network", "create", "--internal", network])
  if (created.code !== 0) throw new Error(`egress network failed: ${created.stderr.trim()}`)
  const started = await docker([
    "run", "-d", "--name", container,
    "--network", "bridge",
    "-v", `${script}:/app/proxy.mjs:ro`,
    "-v", `${options.auditDir}:/audit`,
    "-e", `CC_EGRESS_ALLOW=${options.allow.join(",")}`,
    "-e", "CC_EGRESS_AUDIT=/audit/egress.jsonl",
    "-e", "CC_EGRESS_PORT=3128",
    image, "node", "/app/proxy.mjs",
  ])
  if (started.code !== 0) {
    await docker(["network", "rm", network]).catch(() => undefined)
    throw new Error(`egress sidecar failed: ${started.stderr.trim()}`)
  }
  const connected = await docker(["network", "connect", network, container])
  if (connected.code !== 0) {
    await docker(["rm", "-f", container]).catch(() => undefined)
    await docker(["network", "rm", network]).catch(() => undefined)
    throw new Error(`egress network connect failed: ${connected.stderr.trim()}`)
  }
  const inspect = await docker(["inspect", "-f", `{{(index .NetworkSettings.Networks "${network}").IPAddress}}`, container])
  const proxyHost = inspect.stdout.trim()
  if (inspect.code !== 0 || !proxyHost) {
    await docker(["rm", "-f", container]).catch(() => undefined)
    await docker(["network", "rm", network]).catch(() => undefined)
    throw new Error(`egress sidecar address missing: ${inspect.stderr.trim()}`)
  }
  await waitForProxy(container)
  return {
    network,
    container,
    proxyHost,
    proxyPort: 3128,
    auditPath,
    close: async () => {
      await docker(["rm", "-f", container]).catch(() => undefined)
      await docker(["network", "rm", network]).catch(() => undefined)
    },
  }
}
