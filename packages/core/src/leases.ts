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
  }
  return { ...state, leases: [...state.leases, lease] }
}

export function clearTaint(state: State, taskId: string): State {
  return { ...state, tasks: { ...state.tasks, [taskId]: { ...state.tasks[taskId], taint: "CLEAN" } } }
}

export function rotate(state: State): State {
  return { ...state, generation: state.generation + 1 }
}
