import { spawn } from "node:child_process"
import { mkdir } from "node:fs/promises"
import { join } from "node:path"
import type { Decision } from "@cc-sandbox/contracts"
import { DraftWorkspace, type DraftStatus, type PublishResult } from "./draft.ts"

export { DraftWorkspace } from "./draft.ts"
export type { DraftFile, DraftFileStatus, DraftStatus, PublishResult } from "./draft.ts"

/** The narrowed policy carried by an `allow` decision. */
export type TaskPolicy = Extract<Decision, { kind: "allow" }>["policy"]

export interface TaskSandboxOptions {
  /** Docker image with `bwrap` installed. */
  image: string
  /** Container name; random when omitted. */
  name?: string
  /** Host directory mounted at `workspaceContainerPath`. */
  workspaceHostPath: string
  /** Workspace path inside the container. */
  workspaceContainerPath?: string
  /** Host Unix socket for the credential broker; absent means no broker mount. */
  brokerSocketHostPath?: string
  /** Broker socket path inside the container. */
  brokerSocketContainerPath?: string
  /** Docker memory limit, default `512m`. */
  memory?: string
  /** Docker pids limit, default 256. */
  pidsLimit?: number
  /** Docker CPU limit, default `1`. */
  cpus?: string
  /** Extra container environment variables. */
  env?: Record<string, string>
}

export interface RunResult {
  argv: string[]
  code: number
  stdout: string
  stderr: string
}

export interface TaskSandboxInfo {
  name: string
  image: string
  workspaceHostPath: string
  workspaceContainerPath: string
  brokerSocketContainerPath?: string
}

function runDocker(args: readonly string[]): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = spawn("docker", [...args], { stdio: ["ignore", "pipe", "pipe"] })
    let stdout = ""
    let stderr = ""
    child.stdout?.setEncoding("utf8")
    child.stderr?.setEncoding("utf8")
    child.stdout?.on("data", (chunk: string) => { stdout += chunk })
    child.stderr?.on("data", (chunk: string) => { stderr += chunk })
    child.on("error", reject)
    child.on("close", (code) => resolve({ argv: ["docker", ...args], code: code ?? 1, stdout, stderr }))
  })
}

/**
 * A persistent outer container with a per-command bubblewrap child.
 *
 * The outer container owns the clean rootfs, the workspace volume and the
 * resource limits; bwrap adds the per-task PID/mount/network view. The
 * container is started with `--network none`; `runUnsandboxed` is exposed only
 * for operator checks, not for agent commands.
 */
export class TaskSandbox {
  readonly name: string
  readonly image: string
  readonly workspaceHostPath: string
  readonly workspaceContainerPath: string
  readonly brokerSocketContainerPath?: string

  private readonly options: TaskSandboxOptions
  private readonly drafts = new Map<string, DraftWorkspace>()
  private provisioned = false

  constructor(options: TaskSandboxOptions) {
    this.options = options
    this.image = options.image
    this.name = options.name ?? `cc-task-${process.pid}-${Math.random().toString(36).slice(2, 8)}`
    this.workspaceHostPath = options.workspaceHostPath
    this.workspaceContainerPath = options.workspaceContainerPath ?? "/workspace"
    this.brokerSocketContainerPath = options.brokerSocketHostPath
      ? (options.brokerSocketContainerPath ?? "/run/cc/broker.sock")
      : undefined
  }

  get info(): TaskSandboxInfo {
    return {
      name: this.name,
      image: this.image,
      workspaceHostPath: this.workspaceHostPath,
      workspaceContainerPath: this.workspaceContainerPath,
      brokerSocketContainerPath: this.brokerSocketContainerPath,
    }
  }

  async provision(): Promise<void> {
    await mkdir(this.workspaceHostPath, { recursive: true })
    await runDocker(["rm", "-f", this.name])
    const args = [
      "run", "-d", "--name", this.name,
      "--network", "none",
      "--cap-add", "SYS_ADMIN",
      "--security-opt", "seccomp=unconfined",
      "--read-only",
      "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m",
      "--tmpfs", "/run:rw,nosuid,nodev,size=64m",
      "--pids-limit", String(this.options.pidsLimit ?? 256),
      "--memory", this.options.memory ?? "512m",
      "--cpus", this.options.cpus ?? "1",
      "--mount", `type=bind,source=${this.workspaceHostPath},target=${this.workspaceContainerPath}`,
    ]
    if (this.options.brokerSocketHostPath) {
      args.push("--mount", `type=bind,source=${this.options.brokerSocketHostPath},target=${this.brokerSocketContainerPath}`)
    }
    for (const [key, value] of Object.entries(this.options.env ?? {})) {
      args.push("--env", `${key}=${value}`)
    }
    args.push(this.image, "sleep", "infinity")
    const started = await runDocker(args)
    if (started.code !== 0) {
      throw new Error(`docker run failed: ${started.stderr.trim()}`)
    }
    const running = await runDocker(["inspect", "-f", "{{.State.Running}}", this.name])
    if (running.code !== 0 || running.stdout.trim() !== "true") {
      throw new Error(`sandbox is not running: ${running.stderr.trim()}`)
    }
    this.provisioned = true
  }

  /** Run an agent command through bwrap inside the outer container. */
  async run(argv: readonly string[], cwd: string, policy: TaskPolicy): Promise<RunResult> {
    if (!this.provisioned) throw new Error("sandbox is not provisioned")
    if (argv.length === 0) throw new Error("argv is empty")
    return runDocker([
      "exec", "-i", "-w", cwd, this.name,
      ...this.bwrapArgs(policy, cwd, argv),
    ])
  }

  /** Operator-only check: run in the outer container without the bwrap child. */
  async runUnsandboxed(argv: readonly string[], cwd: string = this.workspaceContainerPath): Promise<RunResult> {
    if (!this.provisioned) throw new Error("sandbox is not provisioned")
    return runDocker(["exec", "-i", "-w", cwd, this.name, ...argv])
  }

  /** Map a host path under the mounted workspace to its in-container path. */
  containerPath(hostPath: string): string {
    if (hostPath === this.workspaceHostPath) return this.workspaceContainerPath
    const prefix = `${this.workspaceHostPath}/`
    if (hostPath.startsWith(prefix)) return join(this.workspaceContainerPath, hostPath.slice(prefix.length))
    return hostPath
  }

  draft(taskId: string): DraftWorkspace {
    const existing = this.drafts.get(taskId)
    if (existing) return existing
    const draft = new DraftWorkspace({ taskId, baseRoot: this.workspaceHostPath })
    this.drafts.set(taskId, draft)
    return draft
  }

  async prepareDraft(taskId: string): Promise<DraftStatus> {
    return this.draft(taskId).prepare()
  }

  async draftStatus(taskId: string): Promise<DraftStatus> {
    return this.draft(taskId).status()
  }

  async publishDraft(taskId: string): Promise<PublishResult> {
    return this.draft(taskId).publish()
  }

  async discardDraft(taskId: string): Promise<void> {
    await this.draft(taskId).discard()
    this.drafts.delete(taskId)
  }

  /** Run an agent command in the Ticket's draft, with only the draft writable. */
  async runInDraft(taskId: string, argv: readonly string[]): Promise<RunResult> {
    const draft = this.draft(taskId)
    const cwd = this.containerPath(draft.draftRoot)
    return this.run(argv, cwd, { mode: "workspace-write", workspaceRoot: cwd })
  }

  async destroy(): Promise<void> {
    await runDocker(["rm", "-f", this.name])
    this.provisioned = false
  }

  private bwrapArgs(policy: TaskPolicy, cwd: string, argv: readonly string[]): string[] {
    const args = [
      "bwrap",
      "--ro-bind", "/", "/",
      "--dev", "/dev",
      "--unshare-pid",
      "--unshare-ipc",
      "--unshare-uts",
      "--proc", "/proc",
      "--die-with-parent",
      "--tmpfs", "/tmp",
      "--chdir", cwd,
    ]
    if (policy.mode === "workspace-write") {
      args.push("--bind", policy.workspaceRoot, policy.workspaceRoot)
    }
    args.push("--", ...argv)
    return args
  }
}
