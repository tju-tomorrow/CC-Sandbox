import type { CleanRequirement, CredentialKind, Lease, Source, State } from "@cc-sandbox/contracts"

export interface GrantInput {
  id: string
  taskId: string
  source: Source
  argvPrefix: string[]
  cwd: string
  hosts: string[]
  credential: CredentialKind
  requires?: CleanRequirement
  expiresAt: string
  remaining: number
  fingerprint?: string
}

export function grantLease(state: State, input: GrantInput): State {
  const tainted = state.tasks[input.taskId]?.taint === "TAINTED"
  const lease: Lease = {
    id: input.id,
    taskId: input.taskId,
    source: input.source,
    argvPrefix: input.argvPrefix,
    cwd: input.cwd,
    hosts: input.hosts,
    credential: input.credential,
    requires: tainted ? "ANY" : input.requires ?? "CLEAN",
    generation: state.generation,
    expiresAt: input.expiresAt,
    remaining: input.remaining,
    ...(input.fingerprint === undefined ? {} : { fingerprint: input.fingerprint }),
  }
  return { ...state, leases: [...state.leases, lease] }
}

/**
 * Sign narrow leases for prefixes the host explicitly marks routine.
 *
 * This is not a global allowlist: the prefixes come from the Ticket's own
 * `Scope.routinePrefixes`, and the lease is bound to the Ticket, cwd, no hosts,
 * no credential and the current generation. It exists so an external Ticket can
 * still run `pwd`/`git status` without waking a human for every command.
 */
export function grantRoutineLeases(state: State, taskId: string, nowIso: string, ttlMs = 10 * 60 * 1000): State {
  const scope = state.tasks[taskId]?.scope
  if (!scope) return state
  let next = state
  const expiresAt = new Date(Date.parse(nowIso) + ttlMs).toISOString()
  for (const [index, argvPrefix] of (scope.routinePrefixes ?? []).entries()) {
    for (const source of ["OWNER", "EXTERNAL"] as const) {
      const id = `routine-${taskId}-${index}-${source.toLowerCase()}`
      // Refresh an expired or exhausted routine lease instead of treating the
      // id as permanently present; otherwise a long-lived Ticket keeps an
      // expired lease and every routine command fails.
      const existing = next.leases.find((lease) => lease.id === id)
      if (existing && Date.parse(existing.expiresAt) > Date.parse(nowIso) && existing.remaining > 0) continue
      if (existing) next = { ...next, leases: next.leases.filter((lease) => lease.id !== id) }
      next = grantLease(next, {
        id,
        taskId,
        source,
        argvPrefix,
        cwd: scope.workspaceRoot,
        hosts: [],
        credential: "none",
        requires: "ANY",
        expiresAt,
        remaining: 100,
      })
    }
  }
  return next
}

export function clearTaint(state: State, taskId: string): State {
  return { ...state, tasks: { ...state.tasks, [taskId]: { ...state.tasks[taskId], taint: "CLEAN" } } }
}

/** Remove one lease immediately; the next action must be re-approved. */
export function revokeLease(state: State, leaseId: string): State {
  return { ...state, leases: state.leases.filter((lease) => lease.id !== leaseId) }
}

/** Remove every lease for a task, e.g. when its Ticket is cancelled. */
export function revokeTaskLeases(state: State, taskId: string): State {
  return { ...state, leases: state.leases.filter((lease) => lease.taskId !== taskId) }
}

export function rotate(state: State): State {
  return { ...state, generation: state.generation + 1 }
}
