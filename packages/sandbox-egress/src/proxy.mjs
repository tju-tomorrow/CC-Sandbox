import { createServer, request as httpRequest } from "node:http"
import { connect } from "node:net"
import { appendFile, mkdir } from "node:fs/promises"
import { dirname } from "node:path"

const allow = (process.env.CC_EGRESS_ALLOW ?? "").split(",").map((item) => item.trim()).filter(Boolean)
const auditPath = process.env.CC_EGRESS_AUDIT
const port = Number(process.env.CC_EGRESS_PORT ?? 3128)

function hostAllowed(host) {
  const normalized = host.toLowerCase().replace(/\.$/, "")
  return allow.some((entry) => {
    const allowed = entry.toLowerCase().replace(/\.$/, "")
    return normalized === allowed || normalized.endsWith(`.${allowed}`)
  })
}

async function audit(record) {
  if (!auditPath) return
  await mkdir(dirname(auditPath), { recursive: true })
  await appendFile(auditPath, `${JSON.stringify(record)}\n`)
}

function splitHostPort(value, fallback) {
  const trimmed = value.trim()
  const match = trimmed.match(/^\[([^\]]+)\](?::(\d+))?$/) ?? trimmed.match(/^([^:]+)(?::(\d+))?$/)
  if (!match) return null
  return { host: match[1], port: Number(match[2] ?? fallback) }
}

const server = createServer((request, response) => {
  let parsed
  try {
    parsed = new URL(request.url ?? "")
  } catch {
    response.writeHead(400).end("bad target\n")
    return
  }
  const allowed = hostAllowed(parsed.hostname)
  void audit({ at: new Date().toISOString(), host: parsed.hostname, port: Number(parsed.port || 80), method: request.method ?? "GET", allowed })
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
  const allowed = hostAllowed(parsed.host)
  void audit({ at: new Date().toISOString(), host: parsed.host, port: parsed.port, method: "CONNECT", allowed })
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

server.listen(port, "0.0.0.0", () => {
  process.stdout.write(`cc-egress proxy :${port} allow=${allow.join(",")}\n`)
})
