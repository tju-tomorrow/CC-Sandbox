import { connect, createServer, type Server } from "node:net"
import { unlink } from "node:fs/promises"
import { readFile } from "node:fs/promises"
import { DUMMY_TOKEN, parseState, type Lease } from "@cc-sandbox/contracts"

export interface BrokerRequest {
  leaseId: string
  taskId: string
  host: string
  presented: string
}

export type BrokerResponse =
  | { ok: true; authorization: string }
  | { ok: false; code: string }

const SECRET_PATTERNS = [
  /\bghp_[A-Za-z0-9]{8,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{8,}\b/g,
  /\bsk-[A-Za-z0-9_-]{8,}\b/g,
]

/** Remove credential-shaped substrings from worker-visible output. */
export function redact(text: string): string {
  let out = text
  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, (match) => `${match.slice(0, 4)}…[redacted]`)
  }
  return out
}

async function readLease(statePath: string, request: BrokerRequest): Promise<Lease | undefined> {
  const text = await readFile(statePath, "utf8")
  const state = parseState(JSON.parse(text))
  return state.leases.find((lease) => lease.id === request.leaseId && lease.taskId === request.taskId && lease.generation === state.generation)
}

export async function authorize(statePath: string, request: BrokerRequest, token: string): Promise<BrokerResponse> {
  if (request.presented !== DUMMY_TOKEN) return { ok: false, code: "presented" }
  if (!token) return { ok: false, code: "no-token" }
  let lease: Lease | undefined
  try {
    lease = await readLease(statePath, request)
  } catch {
    return { ok: false, code: "state" }
  }
  if (!lease) return { ok: false, code: "lease" }
  if (!lease.hosts.includes(request.host)) return { ok: false, code: "host" }
  if (!(Date.parse(lease.expiresAt) > Date.now())) return { ok: false, code: "expired" }
  const text = await readFile(statePath, "utf8")
  const state = parseState(JSON.parse(text))
  const taint = state.tasks[request.taskId]?.taint ?? "CLEAN"
  if (taint === "TAINTED" && lease.requires === "CLEAN") return { ok: false, code: "tainted" }
  return { ok: true, authorization: token }
}

export function probe(sock: string): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect(sock)
    const done = (up: boolean) => {
      socket.removeAllListeners()
      socket.destroy()
      resolve(up)
    }
    socket.once("connect", () => done(true))
    socket.once("error", () => done(false))
  })
}

export function exchange(sock: string, request: BrokerRequest): Promise<BrokerResponse> {
  return new Promise((resolve, reject) => {
    const socket = connect(sock)
    let buffer = ""
    socket.once("error", reject)
    socket.on("connect", () => {
      socket.write(`${JSON.stringify(request)}\n`)
    })
    socket.on("data", (chunk) => {
      buffer += chunk.toString()
      const line = buffer.indexOf("\n")
      if (line < 0) return
      socket.end()
      resolve(JSON.parse(buffer.slice(0, line)) as BrokerResponse)
    })
  })
}

export async function startBroker(sock: string, statePath: string, token: string): Promise<Server> {
  await unlink(sock).catch(() => undefined)
  const server = createServer((socket) => {
    socket.on("error", () => undefined)
    let buffer = ""
    socket.on("data", (chunk) => {
      buffer += chunk.toString()
      const line = buffer.indexOf("\n")
      if (line < 0) return
      const request = JSON.parse(buffer.slice(0, line)) as BrokerRequest
      void authorize(statePath, request, token).then((response) => {
        socket.end(`${JSON.stringify(response)}\n`)
      })
    })
  })
  await new Promise<void>((resolve) => server.listen(sock, resolve))
  return server
}
