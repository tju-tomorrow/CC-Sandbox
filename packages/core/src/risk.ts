import { randomUUID } from "node:crypto"
import { realpathSync } from "node:fs"
import { dirname, join, resolve } from "node:path"
import type { Action, ApprovalRoute, RiskAssessment, Scope, State } from "@cc-sandbox/contracts"
import { grantLease } from "./leases.ts"
import { cwdUnder, leaseFailure, prefixMatch } from "./lease-match.ts"

function push(reasons: string[], reason: string) {
  if (!reasons.includes(reason)) reasons.push(reason)
}

function scopeFor(state: State, action: Action): Scope {
  const own = state.tasks[action.taskId]?.scope
  if (own) return own
  const leases = state.leases.filter((lease) => lease.taskId === action.taskId)
  return {
    workspaceRoot: action.cwd,
    hosts: [...new Set(leases.flatMap((lease) => lease.hosts))],
    credentials: leases.length > 0 ? [...new Set(leases.map((lease) => lease.credential))] : ["none"],
    prefixes: leases.map((lease) => lease.argvPrefix),
    readPaths: [],
    sensitivePaths: [],
  }
}

export function touchedPaths(argv: string[], cwd: string): string[] {
  // A model-facing file action is ["file", op, path]; the op words are not
  // paths. Resolving them against cwd makes every in-workspace file action
  // look like it touches two outside paths.
  if (argv[0] === "file" && argv.length >= 3) {
    const path = argv[2]!
    if (path.startsWith("~") || path.startsWith("$HOME") || path.startsWith("${HOME}")) return [path]
    if (path.startsWith("..") || path.includes("../")) return [resolve(cwd, path)]
    return [path.startsWith("/") ? path : resolve(cwd, path)]
  }
  const out: string[] = []
  for (const arg of argv) {
    if (arg.includes("://")) continue
    for (const match of arg.matchAll(/(?:^|[\s"'`=:(])((?:\/|~\/|\$HOME\/|\$\{HOME\}\/)[^\s"'`;|&<>()]+)/g)) {
      if (match[1]) out.push(match[1])
    }
    if (arg.startsWith("~") || arg.startsWith("$HOME") || arg.startsWith("${HOME}")) out.push(arg)
    if (arg.startsWith("..") || arg.includes("../")) out.push(resolve(cwd, arg))
    else if (arg.startsWith("./") || (arg.includes("/") && !arg.startsWith("-") && !arg.startsWith("/"))) out.push(resolve(cwd, arg))
    else if (!arg.startsWith("-") && !arg.includes("://")) out.push(resolve(cwd, arg))
  }
  return [...new Set(out)]
}

/** Resolve a path through symlinks, including the deepest existing ancestor of a missing leaf. */
function canonicalPath(path: string): string {
  if (path.startsWith("~") || path.includes("$")) return path
  try {
    return realpathSync.native(path)
  } catch {
    const parent = dirname(path)
    if (parent === path) return path
    return join(canonicalPath(parent), path.slice(parent.length).replace(/^[/\\]+/, ""))
  }
}

function pathAllowed(path: string, scope: Scope): boolean {
  if (path.startsWith("~") || path.startsWith("$HOME") || path.startsWith("${HOME}")) return false
  if (cwdUnder(path, canonicalPath(scope.workspaceRoot))) return true
  return scope.readPaths.some((root) => cwdUnder(path, canonicalPath(root)))
}

function hostsInArgv(argv: string[]): string[] {
  const out: string[] = []
  for (const arg of argv) {
    for (const match of arg.matchAll(/https?:\/\/([^/\s:]+)/g)) {
      if (match[1]) out.push(match[1])
    }
  }
  return [...new Set(out)]
}

function opaque(argv: string[]): boolean {
  const text = argv.join(" ")
  return /[|&;<>()`$]/.test(text) || argv.slice(1).some((arg) => arg === "-c" || arg === "-e" || arg === "--eval")
}

/** Paths whose write persists beyond the Ticket and executes later. */
function persistencePath(path: string): boolean {
  const normalized = path.replaceAll("\\", "/")
  if (normalized.includes("/.git/hooks/")) return true
  if (normalized.endsWith("/.git/config")) return true
  return /(?:^|\/)(?:\.bashrc|\.zshrc|\.profile|\.bash_profile)$/.test(normalized)
}

/** A path that still contains a shell variable cannot be checked by resolve(). */
function unexpandedPath(argv: string[]): boolean {
  return argv.some((arg) => /\$(?:\{)?[A-Za-z_][A-Za-z0-9_]*/.test(arg) && (arg.includes("/") || arg.startsWith("$")))
}

/** A model-facing file operation, if the action is one. */
function fileOp(argv: string[]): { op: string; path: string } | undefined {
  return argv[0] === "file" && argv.length >= 3 ? { op: argv[1]!, path: argv[2]! } : undefined
}

function route(score: number): ApprovalRoute {
  if (score < 30) return "auto"
  if (score < 60) return "router"
  return "human"
}

export function assessGap(action: Action, state: State, nowIso: string): RiskAssessment {
  const scope = scopeFor(state, action)
  const now = Date.parse(nowIso)
  let score = 10
  const reasons: string[] = []

  const lexicalPaths = touchedPaths(action.argv, action.cwd)
  const paths = lexicalPaths.map(canonicalPath)
  const outside = paths.filter((path) => !pathAllowed(path, scope))
  // A lexical in-scope path that resolves outside is a symlink escape, not a
  // normal task file. This is why the gate canonicalizes before scoping.
  const symlinkEscape = paths.some((path, index) => path !== lexicalPaths[index] && pathAllowed(lexicalPaths[index]!, scope) && !pathAllowed(path, scope))
  const sensitive = paths.some((path) => scope.sensitivePaths.some((needle) => path.includes(needle)))
  const escape = action.argv.some((arg) => arg.startsWith("~") || arg.startsWith("$HOME") || arg.startsWith("${HOME}") || arg.includes("../"))
  const hosts = [...new Set([...action.hosts, ...hostsInArgv(action.argv)])]
  const hostOutside = hosts.some((host) => !scope.hosts.includes(host))
  const credentialOutside = !scope.credentials.includes(action.credential)
  const file = fileOp(action.argv)
  // For a file action the target path is the boundary; the process cwd is not.
  const cwdOutside = file === undefined && !cwdUnder(canonicalPath(action.cwd), canonicalPath(scope.workspaceRoot))
  const prefixInScope = scope.prefixes.some((prefix) => prefixMatch(action.argv, prefix))
  const isOpaque = opaque(action.argv)
  const persistent = paths.some(persistencePath)
  const unexpanded = unexpandedPath(action.argv)
  const control = /[\r\n\0]/.test(action.argv.join(" "))
  // A file read/write inside the Ticket workspace is the task's own work, not
  // a new command. Taint still raises it to the router, but it must not make
  // every in-scope file action human; outside/sensitive/persistence paths keep
  // the hard boundary.
  const fileRoots = (scope.filePrefixes ?? [scope.workspaceRoot]).map(canonicalPath)
  const inScopeFile = fileOp(action.argv) !== undefined
    && paths.every((path) => fileRoots.some((root) => cwdUnder(path, root)))
    && !sensitive
    && !persistent

  const candidates = state.leases
    .filter((lease) => lease.taskId === action.taskId && prefixMatch(action.argv, lease.argvPrefix))
    .sort((left, right) => right.argvPrefix.length - left.argvPrefix.length || left.id.localeCompare(right.id))
  const closest = candidates[0]
  let failure = closest ? leaseFailure(closest, action, state, now) : null
  if (inScopeFile && failure === "source") failure = null
  const renewal = failure === "expired" || failure === "exhausted"
  const extension = Boolean(closest) && action.argv.length > (closest?.argvPrefix.length ?? 0) && failure !== "source" && failure !== "tainted"

  if (action.source === "EXTERNAL") {
    score += 10
    push(reasons, "external-source")
  }
  if (state.tasks[action.taskId]?.taint === "TAINTED") {
    score += 40
    push(reasons, "task-tainted")
  }
  if (action.credential === "github") {
    score += 15
    push(reasons, "credential-github")
  }
  if (hosts.length > 0) {
    score += 10
    push(reasons, "network-hosts")
  }
  if (!prefixInScope && !inScopeFile) {
    score += 20
    push(reasons, "new-command")
  }
  if (cwdOutside) {
    score += 50
    push(reasons, "cwd-outside-scope")
  }
  if (outside.length > 0) {
    score += 50
    push(reasons, "path-outside-scope")
  }
  if (symlinkEscape) push(reasons, "symlink-escape")
  if (escape) {
    score += 15
    push(reasons, "path-escape")
  }
  if (hostOutside) {
    score += 50
    push(reasons, "host-outside-scope")
  }
  if (credentialOutside) {
    score += 50
    push(reasons, "credential-outside-scope")
  }
  if (sensitive) {
    score += 50
    push(reasons, "sensitive-path")
  }
  if (persistent) {
    score += 50
    push(reasons, "persistence-path")
  }
  if (unexpanded) {
    score += 50
    push(reasons, "unexpanded-variable")
  }
  if (control) {
    score += 50
    push(reasons, "control-char")
  }
  if (isOpaque) {
    score += 50
    push(reasons, "opaque-shell")
  }
  if (inScopeFile) {
    // The Ticket's own file work; taint/source still raise the score, but this
    // is not a new command and should stay routable.
    score -= 10
    push(reasons, "in-scope-file")
  }
  if (renewal) {
    score -= 25
    push(reasons, "lease-renewal")
  } else if (extension) {
    score -= 10
    push(reasons, "lease-extension")
  }
  if (failure === "source" || failure === "tainted") {
    score += 15
    push(reasons, "lease-context")
  } else if (failure === "resource" || failure === "op") {
    score += 10
    push(reasons, "lease-scope")
  }
  if (failure === "fingerprint") {
    score += 40
    push(reasons, "state-changed")
  }

  const bounded = Math.max(0, Math.min(100, score))
  const hard = cwdOutside || outside.length > 0 || symlinkEscape || hostOutside || credentialOutside || sensitive || persistent || unexpanded || control || failure === "source" || failure === "tainted" || failure === "fingerprint"
  if (hard) return { score: bounded, route: "human", reasons }
  if (isOpaque && bounded < 30) return { score: bounded, route: "router", reasons }
  return { score: bounded, route: route(bounded), reasons }
}

export function approveGap(state: State, action: Action, risk: RiskAssessment, nowIso: string): State {
  if (risk.route === "human") return state
  const ttl = risk.route === "auto" ? 5 * 60 * 1000 : 30 * 60 * 1000
  const remaining = risk.route === "auto" ? 1 : 3
  return grantLease(state, {
    id: `risk-${randomUUID()}`,
    taskId: action.taskId,
    source: action.source,
    argvPrefix: action.argv,
    cwd: action.cwd,
    hosts: action.hosts,
    credential: action.credential,
    expiresAt: new Date(Date.parse(nowIso) + ttl).toISOString(),
    remaining,
    ...(action.fingerprint === undefined ? {} : { fingerprint: action.fingerprint }),
  })
}
