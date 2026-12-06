import { spawn } from "node:child_process"
import { cp, mkdir, readFile, readdir, realpath, rm, stat, writeFile } from "node:fs/promises"
import { dirname, join, relative, sep } from "node:path"

export type DraftFileStatus = "added" | "modified" | "deleted"

export interface DraftFile {
  path: string
  status: DraftFileStatus
  additions?: number
  deletions?: number
}

export interface DraftStatus {
  taskId: string
  baseRoot: string
  draftRoot: string
  git: boolean
  files: DraftFile[]
  clean: boolean
}

export interface PublishResult {
  taskId: string
  files: DraftFile[]
  mode: "git-apply" | "copy"
  applied: boolean
}

interface RunResult {
  code: number
  stdout: string
  stderr: string
}

function run(argv: string[], options: { cwd?: string; input?: string } = {}): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(argv[0]!, argv.slice(1), {
      cwd: options.cwd,
      stdio: ["pipe", "pipe", "pipe"],
    })
    let stdout = ""
    let stderr = ""
    child.stdout.setEncoding("utf8")
    child.stderr.setEncoding("utf8")
    child.stdout.on("data", (chunk: string) => { stdout += chunk })
    child.stderr.on("data", (chunk: string) => { stderr += chunk })
    child.on("error", reject)
    child.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }))
    if (options.input !== undefined) child.stdin.end(options.input)
    else child.stdin.end()
  })
}

async function isGitRepo(root: string): Promise<boolean> {
  const result = await run(["git", "-C", root, "rev-parse", "--is-inside-work-tree"]).catch(() => null)
  return result?.code === 0 && result.stdout.trim() === "true"
}

async function exists(path: string): Promise<boolean> {
  try {
    await stat(path)
    return true
  } catch {
    return false
  }
}

function safeRelative(path: string): string | null {
  const normalized = path.replaceAll("\\", "/")
  if (normalized.startsWith("/") || normalized.startsWith("../") || normalized.includes("/../")) return null
  return normalized
}

function skipCopy(source: string): boolean {
  return source.includes(`${sep}.cc-drafts`) || source.includes(`${sep}node_modules`) || source.includes(`${sep}.git${sep}`)
}

async function listFiles(root: string, prefix = ""): Promise<Map<string, string>> {
  const out = new Map<string, string>()
  let entries
  try {
    entries = await readdir(join(root, prefix), { withFileTypes: true })
  } catch {
    return out
  }
  for (const entry of entries) {
    if (entry.name === ".cc-drafts" || entry.name === "node_modules" || entry.name === ".git") continue
    const rel = prefix.length > 0 ? `${prefix}/${entry.name}` : entry.name
    if (entry.isDirectory()) {
      for (const [path, content] of await listFiles(root, rel)) out.set(path, content)
    } else if (entry.isFile()) {
      try {
        out.set(rel, (await readFile(join(root, rel))).toString("base64"))
      } catch {
        out.set(rel, "unreadable")
      }
    }
  }
  return out
}

async function rewriteWorktreeGitdir(draftRoot: string): Promise<void> {
  const gitFile = join(draftRoot, ".git")
  if (!(await exists(gitFile))) return
  const text = await readFile(gitFile, "utf8")
  const match = text.match(/^gitdir:\s*(.+)$/m)
  if (!match) return
  const absolute = match[1]!.trim()
  // macOS resolves /var to /private/var; use the real paths on both sides so
  // the relative pointer is short and valid inside the task container too.
  const realDraft = await realpath(draftRoot).catch(() => draftRoot)
  const realGitdir = await realpath(absolute).catch(() => absolute)
  const rel = relative(realDraft, realGitdir).split(sep).join("/")
  await writeFile(gitFile, `gitdir: ${rel}\n`)
}

/**
 * A per-Ticket draft workspace.
 *
 * The draft is a git worktree when the base is a git repository, and a copied
 * tree otherwise. Nothing written to the draft reaches the base until
 * `publish()`; `discard()` drops it entirely. The draft lives under
 * `<base>/.cc-drafts/<taskId>` so the task container's existing workspace bind
 * covers it without another mount.
 */
export class DraftWorkspace {
  readonly taskId: string
  readonly baseRoot: string
  readonly draftRoot: string

  constructor(options: { taskId: string; baseRoot: string; draftRoot?: string }) {
    this.taskId = options.taskId
    this.baseRoot = options.baseRoot
    this.draftRoot = options.draftRoot ?? join(options.baseRoot, ".cc-drafts", options.taskId)
  }

  get git(): boolean {
    return this._git
  }

  private _git = false

  async prepare(): Promise<DraftStatus> {
    await mkdir(dirname(this.draftRoot), { recursive: true })
    await this.removeDraft()
    this._git = await isGitRepo(this.baseRoot)
    if (this._git) {
      const added = await run(["git", "-C", this.baseRoot, "worktree", "add", "--detach", "--force", this.draftRoot, "HEAD"])
      if (added.code !== 0) {
        // An empty repository has no HEAD to check out; fall back to a copy.
        this._git = false
        await rm(this.draftRoot, { recursive: true, force: true })
      } else {
        await rewriteWorktreeGitdir(this.draftRoot)
        return this.status()
      }
    }
    await mkdir(this.draftRoot, { recursive: true })
    const entries = await readdir(this.baseRoot, { withFileTypes: true })
    for (const entry of entries) {
      if (entry.name === ".cc-drafts" || entry.name === "node_modules" || entry.name === ".git") continue
      await cp(join(this.baseRoot, entry.name), join(this.draftRoot, entry.name), {
        recursive: true,
        filter: (source) => !skipCopy(source),
      })
    }
    return this.status()
  }

  async status(): Promise<DraftStatus> {
    const files = this._git ? await this.gitStatus() : await this.copyStatus()
    return {
      taskId: this.taskId,
      baseRoot: this.baseRoot,
      draftRoot: this.draftRoot,
      git: this._git,
      files,
      clean: files.length === 0,
    }
  }

  async publish(): Promise<PublishResult> {
    const files = (await this.status()).files
    if (files.length === 0) {
      return { taskId: this.taskId, files, mode: this._git ? "git-apply" : "copy", applied: false }
    }
    if (this._git) {
      const staged = await run(["git", "-C", this.draftRoot, "add", "-A"])
      if (staged.code !== 0) throw new Error(`draft add failed: ${staged.stderr.trim()}`)
      const diff = await run(["git", "-C", this.draftRoot, "diff", "--cached", "--binary", "--no-color"])
      await run(["git", "-C", this.draftRoot, "reset", "-q"])
      if (diff.code !== 0) throw new Error(`draft diff failed: ${diff.stderr.trim()}`)
      if (diff.stdout.trim().length === 0) {
        return { taskId: this.taskId, files, mode: "git-apply", applied: false }
      }
      const applied = await run(["git", "-C", this.baseRoot, "apply", "--binary", "--whitespace=nowarn"], { input: diff.stdout })
      if (applied.code !== 0) throw new Error(`publish failed: ${applied.stderr.trim()}`)
      return { taskId: this.taskId, files, mode: "git-apply", applied: true }
    }

    for (const file of files) {
      const rel = safeRelative(file.path)
      if (rel === null) throw new Error(`unsafe draft path: ${file.path}`)
      const target = join(this.baseRoot, rel)
      if (file.status === "deleted") {
        await rm(target, { force: true })
        continue
      }
      await mkdir(dirname(target), { recursive: true })
      await cp(join(this.draftRoot, rel), target, { recursive: true })
    }
    return { taskId: this.taskId, files, mode: "copy", applied: true }
  }

  async discard(): Promise<void> {
    await this.removeDraft()
  }

  private async removeDraft(): Promise<void> {
    if (this._git) {
      await run(["git", "-C", this.baseRoot, "worktree", "remove", "--force", this.draftRoot]).catch(() => undefined)
      await run(["git", "-C", this.baseRoot, "worktree", "prune"]).catch(() => undefined)
    }
    await rm(this.draftRoot, { recursive: true, force: true })
  }

  private async gitStatus(): Promise<DraftFile[]> {
    const status = await run(["git", "-C", this.draftRoot, "status", "--porcelain=v1", "--untracked-files=all"])
    if (status.code !== 0) return []
    const numstat = await run(["git", "-C", this.draftRoot, "diff", "--numstat", "--no-color"])
    const stats = new Map<string, { additions: number; deletions: number }>()
    if (numstat.code === 0) {
      for (const line of numstat.stdout.split("\n")) {
        const [add, del, path] = line.split("\t")
        if (!path) continue
        stats.set(path, { additions: Number(add) || 0, deletions: Number(del) || 0 })
      }
    }
    const files: DraftFile[] = []
    for (const line of status.stdout.split("\n")) {
      if (line.length < 4) continue
      const code = line.slice(0, 2)
      let path = line.slice(3)
      if (path.includes(" -> ")) path = path.split(" -> ").at(-1)!
      const normalized = safeRelative(path)
      if (normalized === null) continue
      const kind: DraftFileStatus = code.includes("D") ? "deleted" : code === "??" || code.includes("A") ? "added" : "modified"
      files.push({ path: normalized, status: kind, ...(stats.get(normalized) ?? {}) })
    }
    return files
  }

  private async copyStatus(): Promise<DraftFile[]> {
    const base = await listFiles(this.baseRoot)
    const draft = await listFiles(this.draftRoot)
    const files: DraftFile[] = []
    for (const [path, content] of draft) {
      if (!base.has(path)) files.push({ path, status: "added" })
      else if (base.get(path) !== content) files.push({ path, status: "modified" })
    }
    for (const path of base.keys()) {
      if (!draft.has(path)) files.push({ path, status: "deleted" })
    }
    return files.sort((left, right) => left.path.localeCompare(right.path))
  }
}
