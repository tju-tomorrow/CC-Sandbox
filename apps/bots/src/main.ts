import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { BotSandboxPool } from "@cc-sandbox/sandbox-task"

const IMAGE = process.env.CC_TASK_IMAGE ?? "cc-task-base:local"
const dir = await mkdtemp(join(tmpdir(), "cc-bots-"))
const root = join(dir, "bots")
const lines: string[] = []
const say = (line: string) => { lines.push(line); console.log(line) }

await mkdir(join(root, "bot-a"), { recursive: true })
await mkdir(join(root, "bot-b"), { recursive: true })
await writeFile(join(root, "bot-a", "secret.txt"), "a-secret\n")
await writeFile(join(root, "bot-b", "secret.txt"), "b-secret\n")

const pool = new BotSandboxPool({ image: IMAGE, workspaceRoot: root })
try {
  const a = await pool.provision("bot-a")
  const b = await pool.provision("bot-b")
  const policy = { mode: "workspace-write" as const, workspaceRoot: "/workspace" }
  const aPwd = await a.run(["pwd"], "/workspace", policy)
  const bPwd = await b.run(["pwd"], "/workspace", policy)
  const aOwn = await a.run(["cat", "/workspace/secret.txt"], "/workspace", policy)
  const aCross = await a.run(["cat", join(root, "bot-b", "secret.txt")], "/workspace", policy)
  const bCross = await b.run(["cat", join(root, "bot-a", "secret.txt")], "/workspace", policy)
  say(`bot-a pwd=${aPwd.stdout.trim()} 自己的秘密=${JSON.stringify(aOwn.stdout.trim())} 读 bot-b 宿主路径退出=${aCross.code}`)
  say(`bot-b pwd=${bPwd.stdout.trim()} 读 bot-a 宿主路径退出=${bCross.code}`)

  const checks = {
    aContainer: aPwd.stdout.trim() === "/workspace",
    bContainer: bPwd.stdout.trim() === "/workspace",
    aOwnReadable: aOwn.stdout.includes("a-secret"),
    aCannotReadB: aCross.code !== 0,
    bCannotReadA: bCross.code !== 0,
  }
  const pass = Object.values(checks).every(Boolean)
  say(`检查 ${JSON.stringify(checks)}`)
  say(`结果 ${pass ? "PASS" : "FAIL"}`)

  await mkdir(join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs")), { recursive: true })
  await writeFile(
    join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs"), "bots-demo.json"),
    `${JSON.stringify({ ranAt: new Date().toISOString(), checks, pass, lines }, null, 2)}\n`,
  )
  if (!pass) process.exitCode = 1
} finally {
  await pool.destroyAll()
  await rm(dir, { recursive: true, force: true })
}
