import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises"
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

  const checks = {
    pwd: pwd.record.stdout?.trim() === "/workspace",
    uname: (uname.record.stdout ?? "").includes("Linux"),
    workspaceRead: (hello.record.stdout ?? "").includes("hello-from-sandbox"),
    gateBlockedEtcPasswd: etc.record.decision !== "allow" && !etc.record.executed,
    gateBlockedEgress: egress.record.decision !== "allow" && !egress.record.executed,
    networkIsolated: network.code !== 0,
    hostPathNotMounted: hostLeak.code !== 0,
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
    checks,
    pass,
    lines,
  }
  await writeFile(join(root, "docs", "sandbox-demo-results.json"), `${JSON.stringify(results, null, 2)}\n`)
  process.exitCode = pass ? 0 : 1
} finally {
  await sandbox.destroy().catch(() => undefined)
  await rm(dir, { recursive: true, force: true })
}
