import { approveGap, commit, computeFingerprint, grantRoutineLeases, revokeLease } from "@cc-sandbox/core"
import { appendAudit, loadState, saveState } from "@cc-sandbox/store"
import type { Action, Decision, Source, CredentialKind, RiskAssessment, State } from "@cc-sandbox/contracts"

export interface ControlPlaneOptions {
  statePath: string
  auditPath?: string
  approval?: "off" | "auto"
  now?: () => string
  brokerUp?: () => Promise<boolean>
  /** Optional state fingerprint; return undefined to leave the action unbound. */
  fingerprint?: (action: Action, state: State) => Promise<string | undefined>
}

export class ControlPlane {
  constructor(private readonly options: ControlPlaneOptions) {}

  async beforeExec(action: Action): Promise<Decision> {
    const loaded = await loadState(this.options.statePath)
    const now = (this.options.now ?? (() => new Date().toISOString()))()
    const state = grantRoutineLeases(loaded, action.taskId, now)
    const subject: Action = action.fingerprint === undefined && this.options.fingerprint
      ? { ...action, fingerprint: await this.options.fingerprint(action, state) }
      : action
    const brokerUp = subject.credential === "github"
      ? await (this.options.brokerUp?.() ?? Promise.resolve(false))
      : true
    let { decision, nextState } = commit(state, subject, now, { brokerUp })
    let risk: RiskAssessment | undefined
    if (decision.kind === "ask") risk = decision.risk
    if (decision.kind === "ask" && this.options.approval === "auto" && decision.risk.route !== "human") {
      const approved = approveGap(nextState, subject, decision.risk, now)
      const retry = commit(approved, subject, now, { brokerUp })
      decision = retry.decision
      nextState = retry.nextState
    }
    await saveState(this.options.statePath, nextState)
    if (this.options.auditPath) {
      await appendAudit(this.options.auditPath, {
        at: now,
        action: subject,
        decision,
        risk,
        taint: nextState.tasks[subject.taskId]?.taint ?? "CLEAN",
      })
    }
    return decision
  }

  /** Revoke one lease immediately; returns whether it existed. */
  async revoke(leaseId: string): Promise<boolean> {
    const state = await loadState(this.options.statePath)
    if (!state.leases.some((lease) => lease.id === leaseId)) return false
    await saveState(this.options.statePath, revokeLease(state, leaseId))
    if (this.options.auditPath) {
      await appendAudit(this.options.auditPath, {
        at: (this.options.now ?? (() => new Date().toISOString()))(),
        kind: "revoke",
        leaseId,
      })
    }
    return true
  }
}

export interface ConfineCall {
  argv: readonly string[]
  policy: { mode: "read-only" | "workspace-write"; workspaceRoot: string }
}

export function commandAction(command: string): Action {
  const raw = command.trim()
  // A newline is a shell separator. Keep it as one opaque token so a short
  // prefix lease such as ["pwd"] cannot authorize the second line.
  const unsafe = /[\r\n\0]/.test(raw)
  const argv = raw.length === 0 ? ["true"] : unsafe ? [raw] : raw.split(/\s+/)
  const hosts = (process.env.CC_HOSTS ?? "").split(",").map((host) => host.trim()).filter((host) => host.length > 0)
  const source: Source = process.env.CC_SOURCE === "EXTERNAL" ? "EXTERNAL" : "OWNER"
  const credential: CredentialKind = process.env.CC_CREDENTIAL === "github" ? "github" : "none"
  return {
    taskId: process.env.CC_TASK && process.env.CC_TASK.length > 0 ? process.env.CC_TASK : "bot-a",
    source,
    argv,
    cwd: process.env.CC_CWD && process.env.CC_CWD.length > 0 ? process.env.CC_CWD : "/repo/bot-a",
    hosts,
    credential,
    causedByUntrusted: process.env.CC_UNTRUSTED === "1",
  }
}

/** Build an Action for a model-facing file operation (read/write/edit/delete/move). */
export function fileAction(op: string, path: string, cwd?: string): Action {
  const base = commandAction(`file ${op} ${path}`)
  return {
    ...base,
    argv: ["file", op, path],
    // A file tool may report the host process cwd; the Ticket workspace is the
    // boundary. Prefer the host-declared CC_CWD, then the caller's cwd.
    cwd: process.env.CC_CWD && process.env.CC_CWD.length > 0 ? process.env.CC_CWD : (cwd ?? base.cwd),
  }
}

export function planeFromEnv(): ControlPlane | null {
  const statePath = process.env.CC_STATE
  if (!statePath) return null
  return new ControlPlane({
    statePath,
    auditPath: process.env.CC_AUDIT && process.env.CC_AUDIT.length > 0 ? process.env.CC_AUDIT : undefined,
    approval: process.env.CC_APPROVAL === "auto" ? "auto" : "off",
    now: () => process.env.CC_NOW && process.env.CC_NOW.length > 0 ? process.env.CC_NOW : new Date().toISOString(),
    brokerUp: async () => process.env.CC_BROKER_UP === "1",
    fingerprint: process.env.CC_FINGERPRINT === "1"
      ? async (action, state) => (await computeFingerprint({
          root: action.cwd,
          argv: action.argv,
          taint: state.tasks[action.taskId]?.taint ?? "CLEAN",
          generation: state.generation,
          policyVersion: process.env.CC_POLICY_VERSION,
          imageDigest: process.env.CC_IMAGE_DIGEST,
        })).fingerprint
      : undefined,
  })
}

export async function runBeforeConfine(plane: ControlPlane, action: Action, confine: (call: ConfineCall) => void): Promise<{ decision: Decision; confined: boolean }> {
  const decision = await plane.beforeExec(action)
  if (decision.kind !== "allow") return { decision, confined: false }
  confine({ argv: action.argv, policy: decision.policy })
  return { decision, confined: true }
}
