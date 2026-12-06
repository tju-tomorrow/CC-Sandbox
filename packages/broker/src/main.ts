import { startBroker } from "./index.ts"

const sock = process.env.CC_BROKER_SOCK
const statePath = process.env.CC_STATE
const token = process.env.GITHUB_TOKEN ?? ""
if (!sock || !statePath) {
  process.stderr.write("CC_BROKER_SOCK and CC_STATE are required\n")
  process.exit(1)
}
await startBroker(sock, statePath, token)
process.stdout.write(`broker ${sock}\n`)
