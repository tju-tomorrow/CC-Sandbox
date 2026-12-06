import { isAbsolute, relative } from "node:path"
import type { Action, DenyCode, Lease, State, Taint } from "@cc-sandbox/contracts"

export function taskTaint(state: State, taskId: string): Taint {
  return state.tasks[taskId]?.taint ?? "CLEAN"
}

export function prefixMatch(argv: readonly string[], prefix: readonly string[]): boolean {
  if (prefix.length === 0 || prefix.length > argv.length) return false
  return prefix.every((part, index) => argv[index] === part)
}

export function cwdUnder(cwd: string, root: string): boolean {
  if (cwd === root) return true
  const rel = relative(root, cwd)
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel)
}

export function hostsSubset(asked: readonly string[], allowed: readonly string[]): boolean {
  return asked.every((host) => allowed.includes(host))
}

const SHELL_META = new Set(["&&", "||", ";", "|", ">", ">>", "<", "<<", "&"])

function unchained(lease: Lease, action: Action): boolean {
  const meta = action.argv.find((part) => SHELL_META.has(part) || part.includes("$(") || part.includes("`"))
  return meta === undefined || lease.argvPrefix.includes(meta)
}

export function leaseFailure(lease: Lease, action: Action, state: State, now: number): DenyCode | null {
  if (lease.source !== action.source) return "source"
  if (!cwdUnder(action.cwd, lease.cwd)) return "resource"
  if (!hostsSubset(action.hosts, lease.hosts)) return "resource"
  // A short prefix such as `pwd` must not authorize `pwd && cat /etc/passwd`.
  if (!unchained(lease, action)) return "op"
  if (lease.credential !== action.credential) return "op"
  if (lease.generation !== state.generation) return "generation"
  if (lease.fingerprint !== undefined && lease.fingerprint !== action.fingerprint) return "fingerprint"
  if (!(Date.parse(lease.expiresAt) > now)) return "expired"
  if (lease.remaining <= 0) return "exhausted"
  if (taskTaint(state, action.taskId) === "TAINTED" && lease.requires === "CLEAN") return "tainted"
  return null
}
