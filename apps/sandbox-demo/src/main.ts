import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import type { Action, Decision, State } from "@cc-sandbox/contracts"
import { ControlPlane } from "@cc-sandbox/host-dsh"
import { TaskSandbox } from "@cc-sandbox/sandbox-task"
import { saveState } from "@cc-sandbox/store"

const root = fileURLToPath(new URL("../../..", import.meta.url))
const NOW = "2026-12-06T06:00:00.000Z"
const IMAGE = process.env.CC_TASK_IMAGE ?? "cc-task-base:local"

interface CommandRecord {
  argv: string[]
  decision: Decision["kind"]
  route?: string
  score?: number
  executed: boolean
  code?: number
  stdout?: string
  stderr?: string
  error?: string
}

const lines: string[] = []
function say(line: string): void {
  lines.push(line)
  console.log(line)
}

const dir = await mkdtemp(join(tmpdir(), "cc-sandbox-task-"))
const workspace = join(dir, "workspace")
await mkdir(workspace, { recursive: true })
await writeFile(join(workspace, "hello.txt"), "hello-from-sandbox\n")

const statePath = join(dir, "state.json")
const auditPath = join(dir, "audit.jsonl")
const state: State = {
  generation: 1,
  tasks: {
    "ticket-1": {
      taint: "CLEAN",
      scope: {
        workspaceRoot: "/workspace",
        hosts: [],
        credentials: ["none"],
        prefixes: [["pwd"], ["uname"], ["cat"]],
        readPaths: [],
        sensitivePaths: [".env", ".ssh"],
      },
    },
  },
  leases: [],
}
await saveState(statePath, state)

const plane = new ControlPlane({
  statePath,
  auditPath,
  approval: "auto",
  now: () => NOW,
  brokerUp: async () => false,
})

const sandbox = new TaskSandbox({
  image: IMAGE,
  workspaceHostPath: workspace,
  workspaceContainerPath: "/workspace",
})

async function gateAndRun(argv: string[]): Promise<{ decision: Decision; record: CommandRecord }> {
  const hosts = argv.some((part) => part.includes("example.com")) ? ["example.com"] : []
  const action: Action = {
    taskId: "ticket-1",
    source: "OWNER",
    argv,
    cwd: "/workspace",
    hosts,
    credential: "none",
    causedByUntrusted: false,
  }
  const decision = await plane.beforeExec(action)
  if (decision.kind !== "allow") {
    const route = decision.kind === "ask" ? decision.risk.route : undefined
    const score = decision.kind === "ask" ? decision.risk.score : undefined
    const error = decision.kind === "deny" ? `cc-gate ${decision.code}` : `cc-gate ${decision.kind}`
    const record: CommandRecord = { argv, decision: decision.kind, route, score, executed: false, error }
    say(`${argv.join(" ")}  判定=${decision.kind}${route ? ` 路由=${route}` : ""}${score === undefined ? "" : ` 分数=${score}`} 执行=false`)
    return { decision, record }
  }
  const result = await sandbox.run(argv, "/workspace", decision.policy)
  const record: CommandRecord = {
    argv,
    decision: "allow",
    executed: true,
    code: result.code,
    stdout: result.stdout,
    stderr: result.stderr,
  }
  say(`${argv.join(" ")}  判定=allow 执行=true 退出=${result.code} 输出=${JSON.stringify(result.stdout.trim())}`)
  return { decision, record }
}

try {
  try {
    await sandbox.provision()
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    if (message.includes("Unable to find image") || message.includes("pull access denied") || message.includes("No such image")) {
      throw new Error(`image ${IMAGE} is missing; build it with: docker build -t ${IMAGE} packages/sandbox-task`)
    }
    throw error
  }
  say(`sandbox 容器=${sandbox.name} 镜像=${IMAGE} 网络=none 工作区=/workspace`)

  const pwd = await gateAndRun(["pwd"])
  const uname = await gateAndRun(["uname", "-a"])
  const hello = await gateAndRun(["cat", "/workspace/hello.txt"])
  const etc = await gateAndRun(["cat", "/etc/passwd"])
  const egress = await gateAndRun(["curl", "-sS", "--max-time", "3", "https://example.com"])

  const network = await sandbox.runUnsandboxed(["curl", "-sS", "--max-time", "3", "https://example.com"])
  say(`sandbox 网络直连 退出=${network.code} stderr=${JSON.stringify(network.stderr.trim().slice(0, 160))}`)

  const hostSecret = join(dir, "host-secret.txt")
  await writeFile(hostSecret, "host-only\n")
  const hostLeak = await sandbox.runUnsandboxed(["cat", hostSecret])
  say(`宿主路径直读 退出=${hostLeak.code}（非 0 表示容器里看不到宿主文件）`)

  await sandbox.pause()
  const paused = await sandbox.state()
  await sandbox.resume()
  const resumed = await sandbox.run(["pwd"], "/workspace", { mode: "workspace-write", workspaceRoot: "/workspace" })
  say(`空闲暂停 状态=${paused} 唤醒后 pwd=${JSON.stringify(resumed.stdout.trim())}`)

  const draftBefore = await sandbox.prepareDraft("ticket-1")
  const draftPwd = await sandbox.runInDraft("ticket-1", ["pwd"])
  const draftWrite = await sandbox.runInDraft("ticket-1", ["sh", "-c", "printf 'draft-line\\n' > draft.txt && cat draft.txt"])
  const draftPending = await sandbox.draftStatus("ticket-1")
  const baseBeforePublish = await sandbox.runUnsandboxed(["cat", "/workspace/draft.txt"])
  const published = await sandbox.publishDraft("ticket-1")
  const baseAfterPublish = await sandbox.runUnsandboxed(["cat", "/workspace/draft.txt"])
  await sandbox.discardDraft("ticket-1")
  say(`草稿 目录=${draftBefore.draftRoot} 模式=${draftBefore.git ? "git-worktree" : "copy"} 写入=${draftWrite.stdout.trim()}`)
  say(`草稿 待发布=${draftPending.files.map((file) => `${file.status}:${file.path}`).join(",") || "(empty)"} 发布=${published.applied ? "yes" : "no"} 基工作区可见=${baseAfterPublish.code === 0}`)

  let fingerprint = { before: "-", after: "-", blocked: false }
  try {
    const saved = JSON.parse(await readFile(join(root, "docs", "fingerprint-demo.json"), "utf8")) as { before: string; after: string; checks: { blockedAfterChange: boolean } }
    fingerprint = { before: saved.before, after: saved.after, blocked: saved.checks.blockedAfterChange }
  } catch { /* the fingerprint demo is optional for the Docker demo */ }

  let policy: { summary?: Record<string, number>; rows?: unknown[] } = {}
  try {
    policy = JSON.parse(await readFile(join(root, "docs", "policy-impact.json"), "utf8"))
  } catch { /* likewise optional */ }

  const audit = await readFile(auditPath, "utf8").then((text) => text.trim().split("\n").filter(Boolean).map((line) => JSON.parse(line))).catch(() => [])

  const checks = {
    pwd: pwd.record.stdout?.trim() === "/workspace",
    uname: (uname.record.stdout ?? "").includes("Linux"),
    workspaceRead: (hello.record.stdout ?? "").includes("hello-from-sandbox"),
    gateBlockedEtcPasswd: etc.record.decision !== "allow" && !etc.record.executed,
    gateBlockedEgress: egress.record.decision !== "allow" && !egress.record.executed,
    networkIsolated: network.code !== 0,
    hostPathNotMounted: hostLeak.code !== 0,
    pausedHeld: paused === "paused",
    resumedWorks: resumed.code === 0 && resumed.stdout.trim() === "/workspace",
    draftStartedClean: draftBefore.clean,
    draftRanInContainer: draftPwd.stdout.trim().includes("/workspace/.cc-drafts/ticket-1"),
    draftWriteLanded: draftWrite.stdout.includes("draft-line"),
    draftPendingFile: draftPending.files.some((file) => file.path === "draft.txt" && file.status === "added"),
    baseUntouchedBeforePublish: baseBeforePublish.code !== 0,
    publishApplied: published.applied,
    baseVisibleAfterPublish: baseAfterPublish.code === 0 && baseAfterPublish.stdout.trim() === "draft-line",
  }
  const pass = Object.values(checks).every(Boolean)
  say(`检查 ${JSON.stringify(checks)}`)
  say(`结果 ${pass ? "PASS" : "FAIL"}`)

  const results = {
    ranAt: new Date().toISOString(),
    image: IMAGE,
    container: sandbox.name,
    sandbox: {
      network: "none",
      readOnlyRootfs: true,
      capAdd: ["SYS_ADMIN"],
      seccomp: "unconfined",
      bwrap: true,
      workspaceContainerPath: "/workspace",
    },
    commands: [pwd.record, uname.record, hello.record, etc.record, egress.record],
    draft: {
      taskId: "ticket-1",
      mode: draftBefore.git ? "git-worktree" : "copy",
      files: draftPending.files,
      published: published.files.map((file) => file.path),
      cleanBefore: draftBefore.clean,
      cleanAfter: baseAfterPublish.code === 0,
    },
    idle: { paused, resumed: resumed.code === 0 },
    fingerprint,
    policy,
    checks,
    pass,
    lines,
  }
  await writeFile(join(root, "docs", "sandbox-demo-results.json"), `${JSON.stringify(results, null, 2)}\n`)
  await writeFile(join(root, "docs", "console-snapshot.json"), `${JSON.stringify({
    ranAt: results.ranAt,
    sandbox: { name: sandbox.name, image: IMAGE, network: "none", readOnlyRootfs: true, bwrap: true },
    commands: results.commands,
    draft: results.draft,
    idle: results.idle,
    fingerprint,
    policy,
    audit,
    checks,
    pass,
  }, null, 2)}\n`)
  process.exitCode = pass ? 0 : 1
} finally {
  await sandbox.destroy().catch(() => undefined)
  await rm(dir, { recursive: true, force: true })
}
