import { execFile } from "node:child_process"
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { emptyState, type Action, type State } from "@cc-sandbox/contracts"
import { computeFingerprint, decide, grantLease } from "@cc-sandbox/core"

const exec = promisify(execFile)
const NOW = "2026-12-06T06:00:00.000Z"
const EXPIRES = "2026-12-07T00:00:00.000Z"

const dir = await mkdtemp(join(tmpdir(), "cc-fingerprint-"))
const workspace = join(dir, "repo")
const lines: string[] = []
const say = (line: string) => { lines.push(line); console.log(line) }

async function git(args: string[]): Promise<void> {
  await exec("git", ["-C", workspace, ...args], {
    env: {
      ...process.env,
      GIT_AUTHOR_DATE: "2026-12-06T00:00:00.000Z",
      GIT_COMMITTER_DATE: "2026-12-06T00:00:00.000Z",
    },
  })
}

try {
  await mkdir(workspace, { recursive: true })
  await git(["init", "-q"])
  await git(["config", "user.email", "cc@example.test"])
  await git(["config", "user.name", "cc-sandbox"])
  await writeFile(join(workspace, "target.txt"), "version-one\n")
  await git(["add", "."])
  await git(["commit", "-qm", "init"])

  const action = (fingerprint?: string): Action => ({
    taskId: "ticket-1",
    source: "OWNER",
    argv: ["cat", "target.txt"],
    cwd: workspace,
    hosts: [],
    credential: "none",
    causedByUntrusted: false,
    ...(fingerprint === undefined ? {} : { fingerprint }),
  })

  const before = await computeFingerprint({
    root: workspace,
    argv: ["cat", "target.txt"],
    taint: "CLEAN",
    generation: 1,
    policyVersion: "demo-v1",
  })

  const state: State = {
    ...emptyState(),
    tasks: {
      "ticket-1": {
        taint: "CLEAN",
        scope: {
          workspaceRoot: workspace,
          hosts: [],
          credentials: ["none"],
          prefixes: [["cat"]],
          readPaths: [],
          sensitivePaths: [".env", ".ssh"],
        },
      },
    },
  }
  const leased = grantLease(state, {
    id: "lease-cat",
    taskId: "ticket-1",
    source: "OWNER",
    argvPrefix: ["cat", "target.txt"],
    cwd: workspace,
    hosts: [],
    credential: "none",
    expiresAt: EXPIRES,
    remaining: 5,
    fingerprint: before.fingerprint,
  })

  const allowed = decide(leased, action(before.fingerprint), NOW)
  say(`指纹 ${before.fingerprint}  动作带同指纹  判定=${allowed.decision.kind}`)

  await writeFile(join(workspace, "target.txt"), "version-two\n")
  const after = await computeFingerprint({
    root: workspace,
    argv: ["cat", "target.txt"],
    taint: "CLEAN",
    generation: 1,
    policyVersion: "demo-v1",
  })
  const changed = decide(allowed.nextState, action(after.fingerprint), NOW)
  say(`指纹 ${after.fingerprint}  文件已变  判定=${changed.decision.kind}/${changed.decision.kind === "deny" ? changed.decision.code : "-"}`)

  const missing = decide(allowed.nextState, action(), NOW)
  say(`动作不带指纹  判定=${missing.decision.kind}/${missing.decision.kind === "deny" ? missing.decision.code : "-"}`)

  const checks = {
    allowed: allowed.decision.kind === "allow",
    blockedAfterChange: changed.decision.kind === "deny" && changed.decision.code === "fingerprint",
    blockedWithoutFingerprint: missing.decision.kind === "deny" && missing.decision.code === "fingerprint",
  }
  const pass = Object.values(checks).every(Boolean)
  say(`检查 ${JSON.stringify(checks)}`)
  say(`结果 ${pass ? "PASS" : "FAIL"}`)

  const out = {
    ranAt: new Date().toISOString(),
    workspace,
    before: before.fingerprint,
    after: after.fingerprint,
    checks,
    pass,
    lines,
  }
  await writeFile(join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs"), "fingerprint-demo.json"), `${JSON.stringify(out, null, 2)}\n`)
  if (!pass) process.exitCode = 1
} finally {
  await rm(dir, { recursive: true, force: true })
}
