import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { redact } from "@cc-sandbox/broker"
import { emptyState, type Action } from "@cc-sandbox/contracts"
import { grantLease } from "@cc-sandbox/core"
import { ControlPlane } from "@cc-sandbox/host-dsh"
import { saveState } from "@cc-sandbox/store"

const NOW = "2026-12-06T06:00:00.000Z"
const EXPIRES = "2099-01-01T00:00:00.000Z"
const dir = await mkdtemp(join(tmpdir(), "cc-revoke-"))
const statePath = join(dir, "state.json")
const lines: string[] = []
const say = (line: string) => { lines.push(line); console.log(line) }

const action: Action = {
  taskId: "ticket-1",
  source: "OWNER",
  argv: ["pytest", "tests/test_a.py"],
  cwd: "/repo",
  hosts: [],
  credential: "none",
  causedByUntrusted: false,
}

try {
  const state = grantLease(emptyState(), {
    id: "lease-pytest",
    taskId: "ticket-1",
    source: "OWNER",
    argvPrefix: ["pytest"],
    cwd: "/repo",
    hosts: [],
    credential: "none",
    expiresAt: EXPIRES,
    remaining: 5,
  })
  state.tasks["ticket-1"] = {
    taint: "CLEAN",
    scope: {
      workspaceRoot: "/repo",
      hosts: [],
      credentials: ["none"],
      prefixes: [["pytest"]],
      readPaths: [],
      sensitivePaths: [".env", ".ssh"],
    },
  }
  await saveState(statePath, state)
  const plane = new ControlPlane({ statePath, now: () => NOW })
  const before = await plane.beforeExec(action)
  const revoked = await plane.revoke("lease-pytest")
  const after = await plane.beforeExec(action)

  const secret = "ghp_abcdefghijklmnop"
  const redacted = redact(`token=${secret} ok`)
  const checks = {
    beforeAllow: before.kind === "allow",
    revoked,
    afterAsk: after.kind === "ask",
    redacted: !redacted.includes(secret) && redacted.includes("[redacted]"),
  }
  const pass = Object.values(checks).every(Boolean)
  say(`撤销前 判定=${before.kind}  撤销=${revoked}  撤销后 判定=${after.kind}`)
  say(`脱敏 ${JSON.stringify(redacted)}`)
  say(`检查 ${JSON.stringify(checks)}`)
  say(`结果 ${pass ? "PASS" : "FAIL"}`)

  await mkdir(join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs")), { recursive: true })
  await writeFile(
    join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs"), "revoke-demo.json"),
    `${JSON.stringify({ ranAt: new Date().toISOString(), checks, pass, lines }, null, 2)}\n`,
  )
  if (!pass) process.exitCode = 1
} finally {
  await rm(dir, { recursive: true, force: true })
}
