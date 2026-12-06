import { execFile } from "node:child_process"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { DraftWorkspace } from "@cc-sandbox/sandbox-task"

const exec = promisify(execFile)
const dir = await mkdtemp(join(tmpdir(), "cc-draft-"))
const workspace = join(dir, "repo")
const lines: string[] = []
const say = (line: string) => { lines.push(line); console.log(line) }

async function git(args: string[]): Promise<void> {
  await exec("git", ["-C", workspace, ...args])
}

try {
  await mkdir(workspace, { recursive: true })
  await git(["init", "-q"])
  await git(["config", "user.email", "cc@example.test"])
  await git(["config", "user.name", "cc-sandbox"])
  await writeFile(join(workspace, "base.txt"), "base\n")
  await git(["add", "."])
  await git(["commit", "-qm", "init"])

  const draft = new DraftWorkspace({ taskId: "ticket-1", baseRoot: workspace })
  const started = await draft.prepare()
  say(`git 草稿 模式=${started.git ? "worktree" : "copy"} 路径=${started.draftRoot} 初始干净=${started.clean}`)

  await writeFile(join(draft.draftRoot, "base.txt"), "base\nfrom-draft\n")
  await writeFile(join(draft.draftRoot, "new.txt"), "new-file\n")
  const pending = await draft.status()
  const baseBefore = await readFile(join(workspace, "base.txt"), "utf8")
  say(`草稿 变更=${pending.files.map((file) => `${file.status}:${file.path}`).join(",")} 基工作区未变=${!baseBefore.includes("from-draft")}`)

  const published = await draft.publish()
  const baseAfter = await readFile(join(workspace, "base.txt"), "utf8")
  const newAfter = await readFile(join(workspace, "new.txt"), "utf8")
  say(`发布 模式=${published.mode} 应用=${published.applied} base.txt=${JSON.stringify(baseAfter.trim())} new.txt=${JSON.stringify(newAfter.trim())}`)

  await draft.discard()
  const reopened = await draft.prepare()
  say(`丢弃后重建 干净=${reopened.clean}`)

  const checks = {
    gitWorktree: started.git,
    startedClean: started.clean,
    pendingBaseModified: pending.files.some((file) => file.path === "base.txt" && file.status === "modified"),
    pendingNewAdded: pending.files.some((file) => file.path === "new.txt" && file.status === "added"),
    baseUntouchedBeforePublish: !baseBefore.includes("from-draft"),
    published: published.applied && published.mode === "git-apply",
    baseAfterPublish: baseAfter.trim() === "base\nfrom-draft" || baseAfter.includes("from-draft"),
    newAfterPublish: newAfter.trim() === "new-file",
    discardClean: reopened.clean,
  }
  const pass = Object.values(checks).every(Boolean)
  say(`检查 ${JSON.stringify(checks)}`)
  say(`结果 ${pass ? "PASS" : "FAIL"}`)

  await mkdir(join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs")), { recursive: true })
  await writeFile(
    join(process.env.CC_OUT_DIR ?? join(import.meta.dirname, "../../..", "docs"), "draft-demo.json"),
    `${JSON.stringify({ ranAt: new Date().toISOString(), checks, pass, lines }, null, 2)}\n`,
  )
  if (!pass) process.exitCode = 1
} finally {
  await rm(dir, { recursive: true, force: true })
}
