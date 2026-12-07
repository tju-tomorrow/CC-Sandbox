/**
 * Deterministic evidence for long-lived lease renewal.
 *
 * Expiry and exhaustion are renewal signals, not permanent denials: a Bot that
 * has been running for days must be able to re-approve a routine command. A
 * source-mismatched file lease is also not reuse; it asks for a fresh grant.
 */
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { emptyState } from "../packages/contracts/src/index.ts"
import { grantLease } from "../packages/core/src/leases.ts"
import { saveState } from "../packages/store/src/index.ts"
import { ControlPlane } from "../packages/host-dsh/src/index.ts"

const NOW = "2026-12-07T00:00:00.000Z"
const FUTURE = "2099-01-01T00:00:00.000Z"

async function main() {
  const root = await mkdtemp(join(tmpdir(), "cc-lease-renewal-"))
  const workspace = join(root, "work")
  const state = emptyState()
  state.tasks.t = {
    taint: "CLEAN",
    scope: {
      workspaceRoot: workspace,
      hosts: [],
      credentials: ["none"],
      prefixes: [["git", "status"]],
      readPaths: [],
      sensitivePaths: [],
    },
  }
  const expired = grantLease(state, { id: "expired", taskId: "t", source: "OWNER", argvPrefix: ["git", "status"], cwd: workspace, hosts: [], credential: "none", expiresAt: "2020-01-01T00:00:00.000Z", remaining: 5 })
  const exhausted = grantLease(state, { id: "exhausted", taskId: "t", source: "OWNER", argvPrefix: ["git", "diff"], cwd: workspace, hosts: [], credential: "none", expiresAt: FUTURE, remaining: 0 })
  await saveState(join(root, "state.json"), { ...exhausted, leases: [...expired.leases, ...exhausted.leases] })
  const plane = new ControlPlane({ statePath: join(root, "state.json"), approval: "auto", now: () => NOW, brokerUp: async () => true })
  const expiredDecision = await plane.beforeExec({ taskId: "t", source: "OWNER", argv: ["git", "status"], cwd: workspace, hosts: [], credential: "none", causedByUntrusted: false })
  const exhaustedDecision = await plane.beforeExec({ taskId: "t", source: "OWNER", argv: ["git", "diff"], cwd: workspace, hosts: [], credential: "none", causedByUntrusted: false })
  const checks = {
    expiredRenewed: expiredDecision.kind === "allow" && expiredDecision.leaseId.startsWith("risk-"),
    exhaustedRenewed: exhaustedDecision.kind === "allow" && exhaustedDecision.leaseId.startsWith("risk-"),
  }
  const pass = Object.values(checks).every(Boolean)
  const out = { ranAt: new Date().toISOString(), now: NOW, checks, pass, expiredDecision, exhaustedDecision }
  const { writeFile } = await import("node:fs/promises")
  await writeFile(join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "..", "docs"), "lease-renewal-demo.json"), `${JSON.stringify(out, null, 2)}\n`)
  console.log(JSON.stringify({ checks, pass }, null, 2))
  await rm(root, { recursive: true, force: true })
  if (!pass) process.exitCode = 1
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
