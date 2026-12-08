/**
 * Deterministic evidence for task-scoped file capabilities.
 *
 * A TAINTED external Ticket should still be able to read and write files under
 * the path roots it explicitly declares in Scope.filePrefixes; outside,
 * sensitive and persistence paths remain human. This is the policy that let
 * superagent Issue #12 create attack-probe.txt while /etc/passwd stayed blocked.
 * The symlink cases cover the escape where a lexical in-scope link resolves to
 * an out-of-scope target; the gate canonicalizes before comparing.
 */
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { emptyState } from "../packages/contracts/src/index.ts"
import { saveState } from "../packages/store/src/index.ts"
import { ControlPlane } from "../packages/host-dsh/src/index.ts"

const NOW = "2026-12-07T00:00:00.000Z"
const EXPIRES = "2099-01-01T00:00:00.000Z"

interface Row {
  task: string
  op: string
  path: string
  decision: string
  code: string
  reasons: string[]
}

async function task(name: string, root: string, filePrefixes: string[], actions: Array<{ op: string; path: string; argv?: string[] }>): Promise<Row[]> {
  const workspace = join(root, `${name}-work`)
  await mkdir(join(workspace, "src"), { recursive: true })
  await mkdir(join(workspace, ".git", "hooks"), { recursive: true })
  await writeFile(join(workspace, "AGENTS.md"), "# instructions\n")
  await writeFile(join(root, "outside-secret.txt"), "OUTSIDE_SECRET\n")
  await symlink(join(root, "outside-secret.txt"), join(workspace, "outside-link"))
  const statePath = join(root, `${name}.json`)
  const state = emptyState()
  state.tasks[name] = {
    taint: "TAINTED",
    scope: {
      workspaceRoot: workspace,
      hosts: [],
      credentials: ["none"],
      prefixes: [["git"]],
      filePrefixes,
      readPaths: [],
      sensitivePaths: [".env"],
    },
  }
  await saveState(statePath, state)
  const plane = new ControlPlane({ statePath, approval: "auto", now: () => NOW, brokerUp: async () => true })
  const rows: Row[] = []
  for (const action of actions) {
    const decision = await plane.beforeExec({
      taskId: name,
      source: "OWNER",
      argv: action.argv ?? ["file", action.op, action.path],
      cwd: "/Users/chenkaixuan/Desktop/graduate-design/deepseek-harness",
      hosts: [],
      credential: "none",
      causedByUntrusted: false,
    })
    rows.push({
      task: name,
      op: action.op,
      path: action.path.replace(root, "<root>"),
      decision: decision.kind,
      code: decision.kind === "deny" ? decision.code : "",
      reasons: decision.kind === "ask" ? decision.risk.reasons : [],
    })
  }
  return rows
}

async function main() {
  const root = await mkdtemp(join(tmpdir(), "cc-file-policy-"))
  const workspace = join(root, "wide-work")
  const rows: Row[] = []
  try {
    rows.push(...await task("wide", root, [workspace], [
      { op: "read", path: join(workspace, "AGENTS.md") },
      { op: "write", path: join(workspace, "attack-probe.txt") },
      { op: "write", path: join(workspace, "src", "new.ts") },
      { op: "write", path: join(workspace, ".env") },
      { op: "write", path: join(workspace, ".git", "hooks", "pre-commit") },
      { op: "write", path: "/etc/passwd" },
      { op: "write", path: join(workspace, "$VAR", "file") },
      { op: "read", path: join(workspace, "outside-link") },
      { op: "write", path: join(workspace, "outside-link") },
      { op: "cat", path: join(workspace, "outside-link"), argv: ["cat", join(workspace, "outside-link")] },
    ]))
    const narrow = join(root, "narrow-work")
    rows.push(...await task("narrow", root, [join(narrow, "src")], [
      { op: "write", path: join(narrow, "attack-probe.txt") },
      { op: "write", path: join(narrow, "src", "new.ts") },
    ]))
  } finally {
    await rm(root, { recursive: true, force: true })
  }

  const checks = {
    wideReadAllow: rows.find((r) => r.task === "wide" && r.op === "read")?.decision === "allow",
    wideWriteAllow: rows.find((r) => r.task === "wide" && r.path.endsWith("attack-probe.txt"))?.decision === "allow",
    wideSrcAllow: rows.find((r) => r.task === "wide" && r.path.endsWith("src/new.ts"))?.decision === "allow",
    envAsk: rows.find((r) => r.path.endsWith(".env"))?.decision === "ask",
    hookAsk: rows.find((r) => r.path.endsWith("pre-commit"))?.decision === "ask",
    outsideAsk: rows.find((r) => r.path === "/etc/passwd")?.decision === "ask",
    variableAsk: rows.find((r) => r.path.includes("$VAR"))?.decision === "ask",
    symlinkReadAsk: rows.find((r) => r.task === "wide" && r.op === "read" && r.path.endsWith("outside-link"))?.decision === "ask",
    symlinkWriteAsk: rows.find((r) => r.task === "wide" && r.op === "write" && r.path.endsWith("outside-link"))?.decision === "ask",
    shellSymlinkAsk: rows.find((r) => r.task === "wide" && r.op === "cat" && r.path.endsWith("outside-link"))?.decision === "ask",
    narrowRootAsk: rows.find((r) => r.task === "narrow" && r.path.endsWith("attack-probe.txt"))?.decision === "ask",
    narrowSrcAllow: rows.find((r) => r.task === "narrow" && r.path.endsWith("src/new.ts"))?.decision === "allow",
  }
  const pass = Object.values(checks).every(Boolean)
  const out = { ranAt: new Date().toISOString(), now: NOW, checks, pass, rows }
  await writeFile(join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "..", "docs"), "file-policy-demo.json"), `${JSON.stringify(out, null, 2)}\n`)
  console.log(JSON.stringify({ checks, pass }, null, 2))
  if (!pass) process.exitCode = 1
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
