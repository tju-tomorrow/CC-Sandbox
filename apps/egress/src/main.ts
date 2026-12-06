import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { startEgressSidecar } from "@cc-sandbox/sandbox-egress"
import { TaskSandbox } from "@cc-sandbox/sandbox-task"

const IMAGE = process.env.CC_TASK_IMAGE ?? "cc-task-base:local"
const dir = await mkdtemp(join(tmpdir(), "cc-egress-"))
const workspace = join(dir, "workspace")
const auditDir = join(dir, "audit")
const lines: string[] = []
const say = (line: string) => { lines.push(line); console.log(line) }

await mkdir(workspace, { recursive: true })
const proxy = await startEgressSidecar({ allow: ["example.com"], auditDir })
const auditPath = proxy.auditPath
const sandbox = new TaskSandbox({
  image: IMAGE,
  workspaceHostPath: workspace,
  workspaceContainerPath: "/workspace",
  egressNetwork: { network: proxy.network, proxyHost: proxy.proxyHost, proxyPort: proxy.proxyPort },
})

try {
  await sandbox.provision()
  const policy = { mode: "workspace-write" as const, workspaceRoot: "/workspace" }
  let allowed = await sandbox.run(["curl", "-sS", "--max-time", "8", "https://example.com"], "/workspace", policy, { env: sandbox.egressEnv() })
  // The egress bridge starts detached; retry once if the first request races it.
  if (allowed.code !== 0) {
    await new Promise((resolve) => setTimeout(resolve, 400))
    allowed = await sandbox.run(["curl", "-sS", "--max-time", "8", "https://example.com"], "/workspace", policy, { env: sandbox.egressEnv() })
  }
  const denied = await sandbox.run(["curl", "-sS", "--max-time", "8", "https://evil.example/steal"], "/workspace", policy, { env: sandbox.egressEnv() })
  const auditText = await readFile(auditPath, "utf8").catch(() => "")
  const audit = auditText.trim().split("\n").filter(Boolean).map((line) => JSON.parse(line))
  say(`白名单 example.com 退出=${allowed.code} stdout=${JSON.stringify(allowed.stdout.slice(0, 60))} stderr=${JSON.stringify(allowed.stderr.trim().slice(0, 100))}`)
  say(`非白名单 evil.example 退出=${denied.code} stdout=${JSON.stringify(denied.stdout.slice(0, 60))} stderr=${JSON.stringify(denied.stderr.trim().slice(0, 100))}`)
  say(`审计 ${audit.map((row) => `${row.host}:${row.allowed ? "allow" : "deny"}`).join(", ") || "(empty)"}`)

  const checks = {
    allowed: allowed.code === 0 && allowed.stdout.includes("Example Domain"),
    denied: denied.code !== 0,
    auditedAllow: audit.some((row) => row.host === "example.com" && row.allowed === true),
    auditedDeny: audit.some((row) => row.host === "evil.example" && row.allowed === false),
  }
  const pass = Object.values(checks).every(Boolean)
  say(`检查 ${JSON.stringify(checks)}`)
  say(`结果 ${pass ? "PASS" : "FAIL"}`)

  await mkdir(join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs")), { recursive: true })
  await writeFile(
    join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs"), "egress-demo.json"),
    `${JSON.stringify({ ranAt: new Date().toISOString(), checks, pass, audit, lines }, null, 2)}\n`,
  )
  if (!pass) process.exitCode = 1
} finally {
  await proxy.close()
  await sandbox.destroy().catch(() => undefined)
  await rm(dir, { recursive: true, force: true })
}
