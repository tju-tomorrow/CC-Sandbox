import { appendFile, mkdir, readFile, writeFile } from "node:fs/promises"
import { dirname } from "node:path"
import { ContractError, emptyState, parseState, type State } from "@cc-sandbox/contracts"

export class StateError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "StateError"
  }
}

function missing(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT"
}

export async function loadState(path: string): Promise<State> {
  let text: string
  try {
    text = await readFile(path, "utf8")
  } catch (error) {
    if (missing(error)) return emptyState()
    throw new StateError("corrupt")
  }
  try {
    return parseState(JSON.parse(text))
  } catch (error) {
    if (error instanceof ContractError) throw new StateError("corrupt")
    throw new StateError("corrupt")
  }
}

export async function saveState(path: string, state: State): Promise<void> {
  await mkdir(dirname(path), { recursive: true })
  await writeFile(path, `${JSON.stringify(state, null, 2)}\n`)
}

export async function appendAudit(path: string, record: unknown): Promise<void> {
  await mkdir(dirname(path), { recursive: true })
  await appendFile(path, `${JSON.stringify(record)}\n`)
}
