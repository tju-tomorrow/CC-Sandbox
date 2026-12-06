import { DUMMY_TOKEN, type Action, type Decision } from "@cc-sandbox/contracts"

export class GateDenied extends Error {
  readonly code: string
  constructor(code: string) {
    super(code)
    this.name = "GateDenied"
    this.code = code
  }
}

export interface ComputerRef {
  id: string
}

export interface CommandRequest {
  argv: string[]
  cwd?: string
  env?: Record<string, string>
  action: Action
}

export interface ProcessEvent {
  type: "start" | "exit"
  env?: Record<string, string>
}

export interface Executable {
  execute(computer: ComputerRef, request: CommandRequest): AsyncIterable<ProcessEvent>
  provision?(computer: ComputerRef): Promise<unknown>
  prepare?(computer: ComputerRef): Promise<unknown>
}

async function* gatedExecute(inner: Executable, gate: { beforeExec(action: Action): Promise<Decision> }, computer: ComputerRef, request: CommandRequest): AsyncIterable<ProcessEvent> {
  const decision = await gate.beforeExec(request.action)
  if (decision.kind !== "allow") throw new GateDenied(decision.kind === "deny" ? decision.code : "ask")
  const env = { ...(request.env ?? {}) }
  if (decision.credential === "swap" || Object.prototype.hasOwnProperty.call(env, "GITHUB_TOKEN")) env.GITHUB_TOKEN = DUMMY_TOKEN
  yield* inner.execute(computer, { ...request, env })
}

export function gateProvider<T extends Executable>(inner: T, gate: { beforeExec(action: Action): Promise<Decision> }): T {
  return new Proxy(inner, {
    get(target, prop, receiver) {
      if (prop !== "execute") return Reflect.get(target, prop, receiver)
      return (computer: ComputerRef, request: CommandRequest) => gatedExecute(target, gate, computer, request)
    },
  })
}
