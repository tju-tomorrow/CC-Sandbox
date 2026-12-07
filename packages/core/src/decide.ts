import type { Action, Decision, State } from "@cc-sandbox/contracts"
import { leaseFailure, prefixMatch } from "./lease-match.ts"
import { assessGap } from "./risk.ts"

export interface CommitOptions {
  brokerUp: boolean
}

function withTaint(state: State, action: Action): State {
  if (!action.causedByUntrusted) return state
  if (state.tasks[action.taskId]?.taint === "TAINTED") return state
  return {
    ...state,
    tasks: { ...state.tasks, [action.taskId]: { ...state.tasks[action.taskId], taint: "TAINTED" } },
  }
}

function gap(action: Action) {
  return {
    taskId: action.taskId,
    argv: action.argv,
    cwd: action.cwd,
    hosts: action.hosts,
    credential: action.credential,
  }
}

export function decide(state: State, action: Action, nowIso: string): { decision: Decision; nextState: State } {
  const nextState = withTaint(state, action)
  const now = Date.parse(nowIso)
  const matched = nextState.leases.filter((lease) => lease.taskId === action.taskId && prefixMatch(action.argv, lease.argvPrefix))
  if (matched.length === 0) {
    return {
      decision: { kind: "ask", gap: gap(action), risk: assessGap(action, nextState, nowIso) },
      nextState,
    }
  }

  const ranked = [...matched].sort((left, right) =>
    right.argvPrefix.length - left.argvPrefix.length
    || (right.source === action.source ? 1 : 0) - (left.source === action.source ? 1 : 0)
    || left.id.localeCompare(right.id))
  const longest = ranked.filter((lease) => lease.argvPrefix.length === ranked[0]!.argvPrefix.length)
  const viable = longest.filter((lease) => leaseFailure(lease, action, nextState, now) === null)
  if (viable.length === 0) {
    const lease = longest[0]!
    const failure = leaseFailure(lease, action, nextState, now)!
    // Expiry and exhaustion are renewal signals, not hard denials: the risk
    // model already discounts a renewal, and a long-lived Ticket must be able
    // to re-approve rather than stop forever.
    if (failure === "expired" || failure === "exhausted") {
      return { decision: { kind: "ask", gap: gap(action), risk: assessGap(action, nextState, nowIso) }, nextState }
    }
    // A file action from a new source may only find an old lease from another
    // source. That is not reuse of the old grant; ask for a fresh one instead
    // of denying the task outright.
    if (failure === "source" && action.argv[0] === "file") {
      return { decision: { kind: "ask", gap: gap(action), risk: assessGap(action, nextState, nowIso) }, nextState }
    }
    return {
      decision: { kind: "deny", code: failure, leaseId: lease.id },
      nextState,
    }
  }

  const lease = viable[0]!
  const decision: Decision = {
    kind: "allow",
    leaseId: lease.id,
    credential: lease.credential === "github" ? "swap" : "none",
    policy: { mode: "workspace-write", workspaceRoot: lease.cwd },
  }
  return {
    decision,
    nextState: {
      ...nextState,
      leases: nextState.leases.map((item) => item.id === lease.id ? { ...item, remaining: item.remaining - 1 } : item),
    },
  }
}

export function commit(state: State, action: Action, nowIso: string, options: CommitOptions): { decision: Decision; nextState: State } {
  const result = decide(state, action, nowIso)
  if (result.decision.kind === "allow" && result.decision.credential === "swap" && !options.brokerUp) {
    return {
      decision: { kind: "deny", code: "broker-unavailable", leaseId: result.decision.leaseId },
      nextState: { ...state, tasks: result.nextState.tasks },
    }
  }
  return result
}
