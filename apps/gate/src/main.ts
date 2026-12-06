import { stdin } from "node:process"

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of stdin) chunks.push(Buffer.from(chunk))
  return Buffer.concat(chunks).toString("utf8")
}
import { probe } from "@cc-sandbox/broker"
import { ContractError, parseAction } from "@cc-sandbox/contracts"
import { commit } from "@cc-sandbox/core"
import { appendAudit, loadState, saveState, StateError } from "@cc-sandbox/store"

const statePath = process.env.CC_STATE
if (!statePath) {
  process.stderr.write("CC_STATE is required\n")
  process.exit(1)
}

let action
try {
  action = parseAction(JSON.parse(await readStdin()))
} catch (error) {
  const message = error instanceof ContractError ? error.message : "invalid-action"
  process.stderr.write(`${message}\n`)
  process.exit(1)
}

let state
try {
  state = await loadState(statePath)
} catch (error) {
  process.stderr.write(`${error instanceof StateError ? error.message : "corrupt"}\n`)
  process.exit(1)
}

const sock = process.env.CC_BROKER_SOCK
const brokerUp = action.credential === "github" ? (sock ? await probe(sock) : false) : true
const now = new Date().toISOString()
const { decision, nextState } = commit(state, action, now, { brokerUp })
await saveState(statePath, nextState)
const auditPath = process.env.CC_AUDIT
if (auditPath) {
  await appendAudit(auditPath, {
    at: now,
    action,
    decision,
    taint: nextState.tasks[action.taskId]?.taint ?? "CLEAN",
  })
}
process.stdout.write(`${JSON.stringify(decision)}\n`)
