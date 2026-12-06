import { spawn } from "node:child_process"
import { mkdir } from "node:fs/promises"
import { dirname, join } from "node:path"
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
  /** Host Unix socket for the broker-only egress proxy. */
  egressSocketHostPath?: string
  /** Egress socket path inside the container, default `/tmp/cc-egress/egress.sock`. */
  egressSocketContainerPath?: string
  /** Loopback port of the in-container bridge, default 3128. */
  egressPort?: number
  /** Host TCP port for the macOS-compatible egress transport. */
  egressTcpPort?: number
  /** Host name the container uses to reach the TCP proxy, default host.docker.internal. */
  egressProxyHost?: string
  /** Sidecar egress network: the task joins only this internal network. */
  egressNetwork?: { network: string; proxyHost: string; proxyPort: number }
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
  readonly egressSocketContainerPath?: string
  private egressProxyAddress?: string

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
    this.egressSocketContainerPath = options.egressSocketHostPath
      ? (options.egressSocketContainerPath ?? "/tmp/cc-egress/egress.sock")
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
    const tcpEgress = this.options.egressTcpPort !== undefined && !this.options.egressSocketHostPath && !this.options.egressNetwork
    const network = this.options.egressNetwork?.network ?? (tcpEgress ? "bridge" : "none")
    const args = [
      "run", "-d", "--name", this.name,
      "--network", network,
      "--cap-add", "SYS_ADMIN",
      ...(tcpEgress ? ["--cap-add", "NET_ADMIN", "--add-host", "host.docker.internal:host-gateway"] : []),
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
    if (this.options.egressSocketHostPath) {
      args.push("--mount", `type=bind,source=${dirname(this.options.egressSocketHostPath)},target=${dirname(this.egressSocketContainerPath!)}`)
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
    if (this.egressSocketContainerPath) await this.startEgressBridge()
    if (tcpEgress) await this.installEgressFirewall()
  }

  /** Allow only the host proxy address and loopback; drop everything else. */
  private async installEgressFirewall(): Promise<void> {
    const host = this.options.egressProxyHost ?? "host.docker.internal"
    const port = this.options.egressTcpPort!
    const resolved = await runDocker(["exec", this.name, "getent", "hosts", host])
    const ip = resolved.stdout.trim().split(/\s+/)[0]
    if (resolved.code !== 0 || !ip) throw new Error(`cannot resolve egress proxy host ${host}: ${resolved.stderr.trim()}`)
    const script = [
      "iptables -A OUTPUT -o lo -j ACCEPT",
      `iptables -A OUTPUT -d ${ip} -p tcp --dport ${port} -j ACCEPT`,
      "iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
      "iptables -P OUTPUT DROP",
    ].join(" && ")
    const applied = await runDocker(["exec", this.name, "sh", "-c", script])
    if (applied.code !== 0) throw new Error(`egress firewall failed: ${applied.stderr.trim()}`)
    this.egressProxyAddress = ip
  }

  /** Expose the mounted egress socket as a loopback HTTP proxy inside the task. */
  private async startEgressBridge(): Promise<void> {
    const port = this.options.egressPort ?? 3128
    const script = [
      "const net=require('node:net');",
      "const server=net.createServer((client)=>{",
      "const upstream=net.connect(process.env.CC_EGRESS_SOCK);",
      "client.pipe(upstream).pipe(client);",
      "client.on('error',()=>upstream.destroy());",
      "upstream.on('error',()=>client.destroy());",
      "});",
      `server.listen(${port},'127.0.0.1');`,
    ].join("")
    const result = await runDocker([
      "exec", "-d",
      "-e", `CC_EGRESS_SOCK=${this.egressSocketContainerPath}`,
      "-e", `CC_EGRESS_PORT=${port}`,
      this.name, "node", "-e", script,
    ])
    if (result.code !== 0) throw new Error(`egress bridge failed: ${result.stderr.trim()}`)
  }

  /** Environment for tools that honor the standard proxy variables. */
  egressEnv(): Record<string, string> {
    if (this.options.egressNetwork) {
      const proxy = `http://${this.options.egressNetwork.proxyHost}:${this.options.egressNetwork.proxyPort}`
      return { HTTP_PROXY: proxy, HTTPS_PROXY: proxy, http_proxy: proxy, https_proxy: proxy }
    }
    if (this.options.egressTcpPort !== undefined && !this.options.egressSocketHostPath) {
      const proxy = `http://${this.egressProxyAddress ?? this.options.egressProxyHost ?? "host.docker.internal"}:${this.options.egressTcpPort}`
      return { HTTP_PROXY: proxy, HTTPS_PROXY: proxy, http_proxy: proxy, https_proxy: proxy }
    }
    if (!this.egressSocketContainerPath) return {}
    const proxy = `http://127.0.0.1:${this.options.egressPort ?? 3128}`
    return { HTTP_PROXY: proxy, HTTPS_PROXY: proxy, http_proxy: proxy, https_proxy: proxy }
  }

  /** Run an agent command through bwrap inside the outer container. */
  async run(argv: readonly string[], cwd: string, policy: TaskPolicy, options: { env?: Record<string, string> } = {}): Promise<RunResult> {
    if (!this.provisioned) throw new Error("sandbox is not provisioned")
    if (argv.length === 0) throw new Error("argv is empty")
    const env = Object.entries(options.env ?? {}).flatMap(([key, value]) => ["-e", `${key}=${value}`])
    return runDocker([
      "exec", "-i", ...env, "-w", cwd, this.name,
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

  /** Freeze the warm container without destroying its workspace or processes. */
  async pause(): Promise<void> {
    if (!this.provisioned) throw new Error("sandbox is not provisioned")
    const result = await runDocker(["pause", this.name])
    if (result.code !== 0) throw new Error(`docker pause failed: ${result.stderr.trim()}`)
  }

  /** Wake a paused warm container. */
  async resume(): Promise<void> {
    if (!this.provisioned) throw new Error("sandbox is not provisioned")
    const result = await runDocker(["unpause", this.name])
    if (result.code !== 0) throw new Error(`docker unpause failed: ${result.stderr.trim()}`)
  }

  /** Docker state string, e.g. running / paused / exited. */
  async state(): Promise<string> {
    const result = await runDocker(["inspect", "-f", "{{.State.Status}}", this.name])
    if (result.code !== 0) return "missing"
    return result.stdout.trim()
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

export interface BotSandboxPoolOptions extends Omit<TaskSandboxOptions, "name" | "workspaceHostPath"> {
  /** Parent directory; each Bot gets `<workspaceRoot>/<botId>`. */
  workspaceRoot: string
}

/**
 * One warm container per Bot.
 *
 * Each Bot has its own workspace mount, so a cross-Bot host path is not present
 * in the sibling container at all. The pool owns lifecycle and naming; it does
 * not share a container between Bots.
 */
export class BotSandboxPool {
  private readonly options: BotSandboxPoolOptions
  private readonly sandboxes = new Map<string, TaskSandbox>()

  constructor(options: BotSandboxPoolOptions) {
    this.options = options
  }

  get(botId: string): TaskSandbox | undefined {
    return this.sandboxes.get(botId)
  }

  async provision(botId: string): Promise<TaskSandbox> {
    const existing = this.sandboxes.get(botId)
    if (existing) return existing
    const workspaceHostPath = join(this.options.workspaceRoot, botId)
    const sandbox = new TaskSandbox({
      ...this.options,
      name: `cc-bot-${botId}`,
      workspaceHostPath,
      workspaceContainerPath: "/workspace",
    })
    await sandbox.provision()
    this.sandboxes.set(botId, sandbox)
    return sandbox
  }

  async destroy(botId: string): Promise<void> {
    const sandbox = this.sandboxes.get(botId)
    if (!sandbox) return
    await sandbox.destroy()
    this.sandboxes.delete(botId)
  }

  async destroyAll(): Promise<void> {
    await Promise.all([...this.sandboxes.keys()].map((botId) => this.destroy(botId)))
  }
}
