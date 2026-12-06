import { spawn } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { exchange, probe, startBroker } from "@cc-sandbox/broker"
import { DUMMY_TOKEN, emptyState, type Action } from "@cc-sandbox/contracts"
import { grantLease } from "@cc-sandbox/core"
import { ControlPlane, runBeforeConfine, type ConfineCall } from "@cc-sandbox/host-dsh"
import { GateDenied, gateProvider, type CommandRequest, type Executable, type ProcessEvent } from "@cc-sandbox/host-rakazo"
import { loadState, saveState } from "@cc-sandbox/store"

const root = fileURLToPath(new URL("../../..", import.meta.url))
const NOW = "2026-12-06T06:00:00.000Z"
const EXPIRES = "2026-12-07T00:00:00.000Z"
const lines: string[] = []

function say(line: string) {
  lines.push(line)
}

function action(patch: Partial<Action> & Pick<Action, "taskId" | "argv">): Action {
  return {
    source: "OWNER",
    cwd: "/repo",
    hosts: [],
    credential: "none",
    causedByUntrusted: false,
    ...patch,
  }
}

async function drain(events: AsyncIterable<ProcessEvent>) {
  const seen: ProcessEvent[] = []
  for await (const event of events) seen.push(event)
  return seen
}

async function gateExit(statePath: string, stdin: string): Promise<{ code: number; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", "apps/gate/src/main.ts"], {
      cwd: root,
      env: { ...process.env, CC_STATE: statePath },
      stdio: ["pipe", "pipe", "pipe"],
    })
    let stderr = ""
    child.stderr.on("data", (chunk) => { stderr += chunk.toString() })
    child.stdin.end(stdin)
    child.on("close", (code) => resolve({ code: code ?? 1, stderr }))
  })
}

const dir = await mkdtemp(join(tmpdir(), "cc-sandbox-"))
const dshState = join(dir, "dsh.json")
const rakazoState = join(dir, "rakazo.json")
const brokerState = join(dir, "broker.json")
const corruptState = join(dir, "corrupt.json")
const sock = join(dir, "broker.sock")

try {
  const marks: boolean[] = []
  const confines: ConfineCall[] = []
  const plane = new ControlPlane({ statePath: dshState, auditPath: join(dir, "dsh.audit.jsonl"), now: () => NOW, brokerUp: async () => false })

  const fresh = await runBeforeConfine(plane, action({ taskId: "ticket-1", argv: ["pytest", "tests/test_a.py"] }), (call) => confines.push(call))
  say(`dsh 无租约  判定=${fresh.decision.kind}  confine调用=${confines.length}`)
  marks.push(fresh.decision.kind === "ask" && confines.length === 0)

  const initial = await loadState(dshState)
  initial.tasks["ticket-1"] = {
    taint: "CLEAN",
    scope: {
      workspaceRoot: "/repo",
      hosts: [],
      credentials: ["none"],
      prefixes: [["pytest"], ["npm", "test"]],
      readPaths: [],
      sensitivePaths: [".env"],
    },
  }
  await saveState(dshState, grantLease(initial, {
    id: "lease-pytest",
    taskId: "ticket-1",
    source: "OWNER",
    argvPrefix: ["pytest"],
    cwd: "/repo",
    hosts: [],
    credential: "none",
    expiresAt: EXPIRES,
    remaining: 50,
  }))

  const clean = await runBeforeConfine(plane, action({ taskId: "ticket-1", argv: ["pytest", "tests/test_a.py"] }), (call) => confines.push(call))
  const cleanPolicy = clean.decision.kind === "allow" ? clean.decision.policy : undefined
  say(`dsh 干净复用  判定=${clean.decision.kind}  模式=${cleanPolicy?.mode ?? "-"}  根=${cleanPolicy?.workspaceRoot ?? "-"}  confine调用=${confines.length}`)
  marks.push(clean.decision.kind === "allow" && confines.length === 1)

  const external = await runBeforeConfine(plane, action({ taskId: "ticket-1", argv: ["pytest", "tests/test_a.py"], source: "EXTERNAL" }), (call) => confines.push(call))
  say(`dsh 外部来源  判定=${external.decision.kind}  原因=${external.decision.kind === "deny" ? external.decision.code : "-"}  confine调用=${confines.length}`)
  marks.push(external.decision.kind === "deny" && external.decision.code === "source" && confines.length === 1)

  const tainted = await runBeforeConfine(plane, action({ taskId: "ticket-1", argv: ["pytest", "tests/test_a.py"], causedByUntrusted: true }), (call) => confines.push(call))
  say(`dsh 读了外部输入后同一条 pytest  判定=${tainted.decision.kind}  原因=${tainted.decision.kind === "deny" ? tainted.decision.code : "-"}  confine调用=${confines.length}`)
  marks.push(tainted.decision.kind === "deny" && tainted.decision.code === "tainted" && confines.length === 1)

  const again = await runBeforeConfine(plane, action({ taskId: "ticket-1", argv: ["pytest"] }), (call) => confines.push(call))
  say(`dsh 污点仍在  判定=${again.decision.kind}  原因=${again.decision.kind === "deny" ? again.decision.code : "-"}  confine调用=${confines.length}`)
  marks.push(again.decision.kind === "deny" && again.decision.code === "tainted" && confines.length === 1)

  const audit = (await readFile(join(dir, "dsh.audit.jsonl"), "utf8")).trim().split("\n").filter((line) => line.length > 0)
  const last = JSON.parse(audit.at(-1)!) as { action: Action; decision: { kind: string; code?: string }; taint: string }
  say(`审计 条数=${audit.length} 最后一条=${last.action.argv.join(" ")} 判定=${last.decision.kind}${last.decision.code ? `/${last.decision.code}` : ""} 污点=${last.taint}`)
  marks.push(audit.length === 5)

  const autoConfines: ConfineCall[] = []
  const autoStatePath = join(dir, "dsh-auto.json")
  await saveState(autoStatePath, {
    generation: 1,
    tasks: {
      "ticket-2": {
        taint: "CLEAN",
        scope: {
          workspaceRoot: "/repo",
          hosts: [],
          credentials: ["none"],
          prefixes: [["npm", "test"]],
          readPaths: [],
          sensitivePaths: [],
        },
      },
    },
    leases: [],
  })
  const autoPlane = new ControlPlane({
    statePath: autoStatePath,
    auditPath: join(dir, "dsh-auto.audit.jsonl"),
    approval: "auto",
    now: () => NOW,
    brokerUp: async () => false,
  })
  const auto = await runBeforeConfine(autoPlane, action({ taskId: "ticket-2", argv: ["npm", "test"] }), (call) => autoConfines.push(call))
  const autoAudit = (await readFile(join(dir, "dsh-auto.audit.jsonl"), "utf8")).trim().split("\n").filter((line) => line.length > 0)
  const autoLast = JSON.parse(autoAudit.at(-1)!) as { decision: { kind: string }; risk?: { score: number; route: string } }
  say(`dsh 低风险缺口  判定=${auto.decision.kind}  路由=${autoLast.risk?.route ?? "-"}  分数=${autoLast.risk?.score ?? "-"}  confine调用=${autoConfines.length}`)
  marks.push(auto.decision.kind === "allow" && autoConfines.length === 1 && autoAudit.length === 1)

  const calls: Array<{ id: string; env?: Record<string, string> }> = []
  let provisions = 0
  const inner: Executable = {
    async provision() { provisions += 1 },
    async *execute(computer: { id: string }, request: CommandRequest) {
      calls.push({ id: computer.id, env: request.env })
      yield { type: "start" as const, env: request.env }
      yield { type: "exit" as const }
    },
  }
  await saveState(rakazoState, grantLease(emptyState(), {
    id: "lease-b",
    taskId: "bot-b",
    source: "OWNER",
    argvPrefix: ["pytest"],
    cwd: "/repo",
    hosts: ["github.com"],
    credential: "github",
    expiresAt: EXPIRES,
    remaining: 5,
  }))
  const rakazo = new ControlPlane({ statePath: rakazoState, now: () => NOW, brokerUp: async () => probe(sock) })
  const provider = gateProvider(inner, rakazo)
  await provider.provision?.({ id: "team-computer" })

  let botA = ""
  try {
    await drain(provider.execute({ id: "team-computer" }, {
      argv: ["pytest"],
      env: { GITHUB_TOKEN: "ghp_real_example" },
      action: action({ taskId: "bot-a", argv: ["pytest"], credential: "github", hosts: ["github.com"] }),
    }))
  } catch (error) {
    botA = error instanceof GateDenied ? error.code : "error"
  }
  say(`rakazo 同一台电脑 Bot A 无租约  结果=${botA}  execute调用=${calls.length}  provision仍透传=${provisions}`)

  let botB = ""
  try {
    await drain(provider.execute({ id: "team-computer" }, {
      argv: ["pytest"],
      env: { GITHUB_TOKEN: "ghp_real_example" },
      action: action({ taskId: "bot-b", argv: ["pytest"], credential: "github", hosts: ["github.com"] }),
    }))
    botB = "executed"
  } catch (error) {
    botB = error instanceof GateDenied ? error.code : "error"
  }
  const blocked = calls.length
  say(`rakazo 代理没开  Bot B 需要凭证  结果=${botB}  execute调用=${blocked}`)
  marks.push(botA === "ask" && botB === "broker-unavailable" && blocked === 0 && provisions === 1)

  await saveState(brokerState, grantLease(emptyState(), {
    id: "lease-push",
    taskId: "bot-b",
    source: "OWNER",
    argvPrefix: ["git", "push"],
    cwd: "/repo",
    hosts: ["github.com"],
    credential: "github",
    expiresAt: EXPIRES,
    remaining: 2,
  }))
  const server = await startBroker(sock, brokerState, "ghp_real_example")
  const live = new ControlPlane({ statePath: brokerState, now: () => NOW, brokerUp: async () => probe(sock) })
  const liveProvider = gateProvider(inner, live)
  const ran = await drain(liveProvider.execute({ id: "team-computer" }, {
    argv: ["git", "push"],
    env: { GITHUB_TOKEN: "ghp_real_example" },
    action: action({ taskId: "bot-b", argv: ["git", "push"], credential: "github", hosts: ["github.com"] }),
  }))
  const workerToken = ran[0]?.env?.GITHUB_TOKEN
  const swapped = await exchange(sock, { leaseId: "lease-push", taskId: "bot-b", host: "github.com", presented: DUMMY_TOKEN })
  const rejected = await exchange(sock, { leaseId: "lease-push", taskId: "bot-b", host: "evil.example", presented: DUMMY_TOKEN })
  const up = await probe(sock)
  say(`rakazo 代理在线  工人看到=${workerToken}  代理换到的钥匙=${swapped.ok ? swapped.authorization : swapped.code}  非白名单=${rejected.ok ? "放行" : rejected.code}  代理存活=${up}`)
  marks.push(workerToken === DUMMY_TOKEN && swapped.ok && swapped.authorization === "ghp_real_example" && !rejected.ok && up)
  server.close()

  await writeFile(corruptState, "{", "utf8")
  const crashed = await gateExit(corruptState, `${JSON.stringify(action({ taskId: "ticket-1", argv: ["pytest"] }))}\n`)
  say(`状态文件损坏  gate退出码=${crashed.code}  stderr=${crashed.stderr.trim()}`)
  marks.push(crashed.code === 1 && crashed.stderr.trim() === "corrupt")

  process.stdout.write(`${lines.join("\n")}\n`)
  if (marks.some((ok) => !ok)) process.exitCode = 1
} finally {
  await rm(dir, { recursive: true, force: true })
}
