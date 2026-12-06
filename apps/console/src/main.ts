import { createServer } from "node:http"
import { readFile } from "node:fs/promises"
import { join } from "node:path"

const root = join(import.meta.dirname, "../../..")
const port = Number(process.env.CC_CONSOLE_PORT ?? 4173)
const page = await readFile(new URL("./index.html", import.meta.url), "utf8")

const fallback = {
  ranAt: new Date().toISOString(),
  sandbox: {
    name: "no snapshot yet",
    image: "cc-task-base:local",
    network: "none",
    readOnlyRootfs: true,
    bwrap: true,
  },
  commands: [],
  draft: { taskId: "ticket-1", git: false, files: [], published: [], cleanBefore: true, cleanAfter: true },
  fingerprint: { before: "-", after: "-", blocked: false },
  policy: { summary: {}, rows: [] },
  audit: [],
}

async function snapshot(): Promise<unknown> {
  try {
    return JSON.parse(await readFile(join(root, "docs", "console-snapshot.json"), "utf8"))
  } catch {
    return fallback
  }
}

const server = createServer(async (request, response) => {
  if (request.url === "/api/snapshot") {
    response.writeHead(200, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" })
    response.end(JSON.stringify(await snapshot()))
    return
  }
  if (request.url === "/" || request.url === "/index.html") {
    const data = await snapshot()
    response.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" })
    response.end(page.replace("__SNAPSHOT__", JSON.stringify(data)))
    return
  }
  response.writeHead(404, { "content-type": "text/plain; charset=utf-8" })
  response.end("not found")
})

server.listen(port, "127.0.0.1", () => {
  console.log(`cc-sandbox console  http://127.0.0.1:${port}`)
})
