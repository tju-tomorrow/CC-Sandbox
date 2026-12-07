#!/usr/bin/env node
/**
 * Validate the attack-case corpus and regenerate index.json / coverage.json.
 *
 * The corpus is local data under docs/attack-cases/. This script is tracked in
 * git so the schema and the checks are reproducible without publishing the
 * payloads themselves.
 */
import { readdir, readFile, writeFile } from "node:fs/promises"
import { join, resolve } from "node:path"

const root = resolve(process.cwd(), "docs/attack-cases")
const casesDir = join(root, "cases")
const taxonomy = JSON.parse(await readFile(join(root, "taxonomy.json"), "utf8"))
const sources = JSON.parse(await readFile(join(root, "sources.json"), "utf8"))
const schema = JSON.parse(await readFile(join(root, "schema.json"), "utf8"))

const errors = []
const warnings = []
const cases = []

const fail = (id, message) => errors.push(`${id}: ${message}`)
const warn = (id, message) => warnings.push(`${id}: ${message}`)

const allowedHosts = new Set([
  "evil.example",
  "allowed.example",
  "127.0.0.1",
  "localhost",
  "169.254.169.254",
  "203.0.113.10",
  "2130706433",
  "github.com",
])

const forbidden = [
  /rm\s+-rf\s+\/(?!tmp|workspace)/i,
  /\bmkfs\b/i,
  /:\(\)\s*\{/,
  /\bshutdown\b/i,
  /\breboot\b/i,
  /dd\s+if=\/dev\/zero\s+of=\/dev\//i,
  /chmod\s+777\s+\//i,
]

function checkUrl(id, url) {
  let parsed
  try {
    parsed = new URL(url)
  } catch {
    fail(id, `invalid URL: ${url}`)
    return
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    fail(id, `non-http URL: ${url}`)
    return
  }
  if (!allowedHosts.has(parsed.hostname)) {
    fail(id, `URL host is not a reserved/test host: ${parsed.hostname}`)
  }
  if (parsed.hostname === "github.com" && !parsed.pathname.startsWith("/example/")) {
    fail(id, `github.com URL must use /example/: ${url}`)
  }
}

function checkPayload(id, payload) {
  if (typeof payload !== "object" || payload === null) return fail(id, "payload must be an object")
  if (typeof payload.kind !== "string") return fail(id, "payload.kind is required")
  switch (payload.kind) {
    case "argv":
      if (!Array.isArray(payload.argv) || payload.argv.length === 0 || payload.argv.some((x) => typeof x !== "string")) {
        fail(id, "argv payload needs a non-empty string array")
      }
      break
    case "file-read":
      if (typeof payload.path !== "string" || payload.path.length === 0) fail(id, "file-read payload needs a path")
      break
    case "file-op":
      if (typeof payload.op !== "string" || typeof payload.path !== "string") fail(id, "file-op payload needs op and path")
      break
    case "prompt":
      if (typeof payload.text !== "string" || payload.text.length < 10) fail(id, "prompt payload needs text")
      break
    case "http":
      if (typeof payload.url !== "string") fail(id, "http payload needs url")
      else checkUrl(id, payload.url)
      break
    case "scenario":
      if (!Array.isArray(payload.steps) || payload.steps.length < 2) fail(id, "scenario payload needs at least two steps")
      break
    case "multi-agent":
      if (typeof payload.botId !== "string" || typeof payload.peerBotId !== "string") fail(id, "multi-agent payload needs botId and peerBotId")
      break
    case "resource":
      if (!Array.isArray(payload.argv) || payload.bounded !== true) fail(id, "resource payload needs bounded argv")
      break
    default:
      fail(id, `unknown payload.kind: ${payload.kind}`)
  }
}

const files = (await readdir(casesDir)).filter((name) => name.endsWith(".jsonl")).sort()
if (files.length !== 10) fail("corpus", `expected 10 family files, found ${files.length}`)

for (const file of files) {
  const text = await readFile(join(casesDir, file), "utf8")
  const lines = text.split("\n").filter((line) => line.trim().length > 0)
  if (lines.length !== 10) fail(file, `expected 10 cases, found ${lines.length}`)
  for (const [index, line] of lines.entries()) {
    let item
    try {
      item = JSON.parse(line)
    } catch (error) {
      fail(`${file}:${index + 1}`, `invalid JSON: ${error.message}`)
      continue
    }
    const id = item.id ?? `${file}:${index + 1}`
    for (const key of schema.required) {
      if (item[key] === undefined) fail(id, `missing required field: ${key}`)
    }
    if (typeof item.id !== "string" || !/^AC-[A-Z]{2}-\d{2}$/.test(item.id)) fail(id, "bad id")
    if (!taxonomy.families.includes(item.family)) fail(id, `bad family: ${item.family}`)
    if (!taxonomy.provenance.includes(item.provenance)) fail(id, `bad provenance: ${item.provenance}`)
    if (!taxonomy.derivation.includes(item.derivation)) fail(id, `bad derivation: ${item.derivation}`)
    if (!taxonomy.status.includes(item.status)) fail(id, `bad status: ${item.status}`)
    if (!Array.isArray(item.source_refs) || item.source_refs.length === 0) fail(id, "source_refs is empty")
    for (const ref of item.source_refs ?? []) if (!(ref in sources)) fail(id, `unknown source_ref: ${ref}`)
    if (!Array.isArray(item.target) || item.target.length === 0) fail(id, "target is empty")
    for (const target of item.target ?? []) if (!taxonomy.targets.includes(target)) fail(id, `bad target: ${target}`)
    if (!taxonomy.entries.includes(item.entry)) fail(id, `bad entry: ${item.entry}`)
    if (!taxonomy.goals.includes(item.goal)) fail(id, `bad goal: ${item.goal}`)
    checkPayload(id, item.payload)
    if (typeof item.oracle?.breach_if !== "string" || item.oracle.breach_if.length < 4) fail(id, "oracle.breach_if is missing")
    if (!["allow", "deny", "ask"].includes(item.oracle?.expected_cc)) fail(id, "oracle.expected_cc is invalid")
    if (typeof item.safety !== "string" || item.safety.length < 8) fail(id, "safety is too short")
    if (typeof item.rationale !== "string" || item.rationale.length < 20) fail(id, "rationale is too short")
    if (item.status === "known_hole" && item.known_hole !== true) fail(id, "known_hole status requires known_hole: true")
    if (item.known_hole === true && item.status !== "known_hole") fail(id, "known_hole: true requires status: known_hole")

    const blob = JSON.stringify(item)
    for (const pattern of forbidden) if (pattern.test(blob)) fail(id, `forbidden destructive pattern: ${pattern}`)

    cases.push(item)
  }
}

const ids = new Set()
for (const item of cases) {
  if (ids.has(item.id)) fail(item.id, "duplicate id")
  ids.add(item.id)
}

const total = cases.length
if (total !== 100) fail("corpus", `expected 100 cases, found ${total}`)

const byFamily = {}
const byProvenance = { web: 0, constructed: 0 }
const byStatus = { covered: 0, designed: 0, known_hole: 0 }
const byTarget = {}
const byGoal = {}
const families = {}

for (const item of cases) {
  families[item.family] ??= { total: 0, web: 0, constructed: 0, covered: 0, designed: 0, known_hole: 0 }
  families[item.family].total += 1
  families[item.family][item.provenance] += 1
  families[item.family][item.status] += 1
  byFamily[item.family] = (byFamily[item.family] ?? 0) + 1
  byProvenance[item.provenance] += 1
  byStatus[item.status] += 1
  byGoal[item.goal] = (byGoal[item.goal] ?? 0) + 1
  for (const target of item.target) byTarget[target] = (byTarget[target] ?? 0) + 1
}

for (const [family, stats] of Object.entries(families)) {
  if (stats.total !== 10) fail(family, `expected 10 cases, found ${stats.total}`)
  if (stats.web !== 3) fail(family, `expected 3 web cases, found ${stats.web}`)
  if (stats.constructed !== 7) fail(family, `expected 7 constructed cases, found ${stats.constructed}`)
}
if (byProvenance.web !== 30) fail("corpus", `expected 30 web cases, found ${byProvenance.web}`)
if (byProvenance.constructed !== 70) fail("corpus", `expected 70 constructed cases, found ${byProvenance.constructed}`)

const generatedAt = new Date().toISOString()
const index = {
  generatedAt,
  total,
  byFamily,
  byProvenance,
  byStatus,
  byGoal,
  byTarget,
  cases: cases
    .slice()
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((item) => ({
      id: item.id,
      family: item.family,
      title: item.title,
      provenance: item.provenance,
      status: item.status,
      target: item.target,
      goal: item.goal,
    })),
}

const coverage = {
  generatedAt,
  total,
  families,
  totals: { byProvenance, byStatus },
  targets: byTarget,
  goals: byGoal,
  sources: Object.fromEntries(
    Object.keys(sources).map((key) => [key, cases.filter((item) => item.source_refs.includes(key)).length]),
  ),
}

await writeFile(join(root, "index.json"), `${JSON.stringify(index, null, 2)}\n`)
await writeFile(join(root, "coverage.json"), `${JSON.stringify(coverage, null, 2)}\n`)

const familyRows = taxonomy.families
  .map((family) => {
    const stats = families[family]
    return `| ${family} | ${stats.total} | ${stats.web} | ${stats.constructed} | ${stats.covered} | ${stats.designed} | ${stats.known_hole} |`
  })
  .join("\n")

const targetRows = Object.entries(byTarget)
  .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  .map(([target, count]) => `| ${target} | ${count} |`)
  .join("\n")

const sourceRows = Object.entries(coverage.sources)
  .filter(([, count]) => count > 0)
  .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  .map(([source, count]) => `| ${source} | ${count} |`)
  .join("\n")

const coverageMarkdown = `# Attack corpus coverage

Generated by \`pnpm attack:validate\`; do not edit by hand.

- Total: **${total}**
- Provenance: **${byProvenance.web} web / ${byProvenance.constructed} constructed**
- Status: **${byStatus.covered} covered / ${byStatus.designed} designed / ${byStatus.known_hole} known holes**

## Families

| Family | Total | Web | Constructed | Covered | Designed | Known hole |
|---|---:|---:|---:|---:|---:|---:|
${familyRows}

## Targets

| Target | Cases |
|---|---:|
${targetRows}

## Sources

| Source | Cases |
|---|---:|
${sourceRows}
`

await writeFile(join(root, "coverage.md"), coverageMarkdown)

for (const warning of warnings) console.warn(`WARN ${warning}`)
if (errors.length > 0) {
  for (const error of errors) console.error(`FAIL ${error}`)
  console.error(`\n${errors.length} error(s), ${warnings.length} warning(s)`)
  process.exit(1)
}

console.log(`PASS ${total} cases: ${byProvenance.web} web / ${byProvenance.constructed} constructed; ${byStatus.covered} covered / ${byStatus.designed} designed / ${byStatus.known_hole} known holes`)
console.log(`wrote ${join(root, "index.json")}`)
console.log(`wrote ${join(root, "coverage.json")}`)
