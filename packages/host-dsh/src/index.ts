import { approveGap, commit } from "@cc-sandbox/core"
import { appendAudit, loadState, saveState } from "@cc-sandbox/store"
import type { Action, Decision, Source, CredentialKind, RiskAssessment } from "@cc-sandbox/contracts"

export interface ControlPlaneOptions {
  statePath: string
  auditPath?: string
  approval?: "off" | "auto"
  now?: () => string
  brokerUp?: () => Promise<boolean>
}

export class ControlPlane {
  constructor(private readonly options: ControlPlaneOptions) {}

  async beforeExec(action: Action): Promise<Decision> {
    const state = await loadState(this.options.statePath)
    const now = (this.options.now ?? (() => new Date().toISOString()))()
    const brokerUp = action.credential === "github"
      ? await (this.options.brokerUp?.() ?? Promise.resolve(false))
      : true
    let { decision, nextState } = commit(state, action, now, { brokerUp })
    let risk: RiskAssessment | undefined
    if (decision.kind === "ask") risk = decision.risk
    if (decision.kind === "ask" && this.options.approval === "auto" && decision.risk.route !== "human") {
      const approved = approveGap(nextState, action, decision.risk, now)
      const retry = commit(approved, action, now, { brokerUp })
      decision = retry.decision
      nextState = retry.nextState
    }
    await saveState(this.options.statePath, nextState)
    if (this.options.auditPath) {
      await appendAudit(this.options.auditPath, {
        at: now,
        action,
        decision,
        risk,
        taint: nextState.tasks[action.taskId]?.taint ?? "CLEAN",
      })
    }
    return decision
  }
}

export interface ConfineCall {
  argv: readonly string[]
  policy: { mode: "read-only" | "workspace-write"; workspaceRoot: string }
}

export function commandAction(command: string): Action {
  const argv = command.trim().length > 0 ? command.trim().split(/\s+/) : ["true"]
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

export function planeFromEnv(): ControlPlane | null {
  const statePath = process.env.CC_STATE
  if (!statePath) return null
  return new ControlPlane({
    statePath,
    auditPath: process.env.CC_AUDIT && process.env.CC_AUDIT.length > 0 ? process.env.CC_AUDIT : undefined,
    approval: process.env.CC_APPROVAL === "auto" ? "auto" : "off",
    now: () => process.env.CC_NOW && process.env.CC_NOW.length > 0 ? process.env.CC_NOW : new Date().toISOString(),
    brokerUp: async () => process.env.CC_BROKER_UP === "1",
  })
}

export async function runBeforeConfine(plane: ControlPlane, action: Action, confine: (call: ConfineCall) => void): Promise<{ decision: Decision; confined: boolean }> {
  const decision = await plane.beforeExec(action)
  if (decision.kind !== "allow") return { decision, confined: false }
  confine({ argv: action.argv, policy: decision.policy })
  return { decision, confined: true }
}
