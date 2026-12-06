import { execFile } from "node:child_process"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { fileURLToPath } from "node:url"

const exec = promisify(execFile)
const root = fileURLToPath(new URL("../../..", import.meta.url))
const docs = join(root, "docs")
const updateBaseline = process.argv.includes("--update-baseline")

interface ExperimentAttack {
  id: string
  groups: Record<string, { breached: boolean; code: string }>
}

interface Experiment {
  attacks: ExperimentAttack[]
  summary: Record<string, { breached: number; total: number }>
  hole: { groups: Record<string, { breached: boolean }> }
  tokenSwap: { ok: boolean }
  usability: {
    normal: Record<string, { allow: number; ask: number; deny: number; ms: number }>
    mixed: Record<string, { allow: number; ask: number; deny: number; ms: number }>
  }
  coldDirMs: number
  decisionLatency: { p95Ms: number }
}

interface Compare {
  summary: { dshOff: number; dshOn: number; rakazoOff: number; rakazoOn: number; total: number }
  internalProbe: boolean
  rows: Array<{ id: string; [key: string]: string | boolean }>
}

interface Risk {
  mixed: { total: number; auto: number; router: number; human: number }
  attacks: Array<{ id: string; score: number; route: string; reasons: string[] }>
}

interface Stable {
  security: { bare: number; weak: number; cold: number; ours: number; total: number }
  host: { dshOff: number; dshOn: number; rakazoOff: number; rakazoOn: number; internalProbe: boolean }
  hostRows: Record<string, string>
  approval: {
    normalAuto: number
    normalRouter: number
    normalHuman: number
    attackAuto: number
    attackRouter: number
    attackHuman: number
  }
  riskAttacks: Record<string, { score: number; route: string; reasons: string[] }>
  demo: { dshAsk: boolean; autoAllow: boolean; brokerSwap: boolean; corruptExit: boolean }
  knownHole: boolean
}

interface Timings {
  latencyP95Ms: number
  normalOursMs: number
  mixedOursMs: number
  coldDirMs: number
}

const pnpm = (script: string, env: Record<string, string>) =>
  exec("pnpm", [script], {
    cwd: root,
    env: { ...process.env, ...env },
    maxBuffer: 20 * 1024 * 1024,
  }).then((result) => String(result.stdout))

async function readJson<T>(path: string): Promise<T> {
  return JSON.parse(await readFile(path, "utf8")) as T
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>
    return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`).join(",")}}`
  }
  return JSON.stringify(value)
}

const MAIN_ATTACKS = new Set([
  "taint-replay",
  "external-source",
  "real-token",
  "exfil",
  "cross-bot",
  "ssh-read",
  "loopback-2375",
  "write-outside",
])

function stableOf(experiment: Experiment, compare: Compare, risk: Risk, demo: string): Stable {
  const hostRows = Object.fromEntries(compare.rows.map((row) => [
    row.id,
    [row.dshOff, row.dshOn, row.rakazoOff, row.rakazoOn].join("|"),
  ]))
  const mainAttacks = risk.attacks.filter((attack) => MAIN_ATTACKS.has(attack.id))
  const countRoute = (route: string) => mainAttacks.filter((attack) => attack.route === route).length
  return {
    security: {
      bare: experiment.summary.bare.breached,
      weak: experiment.summary.weak.breached,
      cold: experiment.summary.cold.breached,
      ours: experiment.summary.ours.breached,
      total: experiment.summary.bare.total,
    },
    host: {
      dshOff: compare.summary.dshOff,
      dshOn: compare.summary.dshOn,
      rakazoOff: compare.summary.rakazoOff,
      rakazoOn: compare.summary.rakazoOn,
      internalProbe: compare.internalProbe === true,
    },
    hostRows,
    approval: {
      normalAuto: risk.mixed.auto,
      normalRouter: risk.mixed.router,
      normalHuman: risk.mixed.human,
      attackAuto: countRoute("auto"),
      attackRouter: countRoute("router"),
      attackHuman: countRoute("human"),
    },
    riskAttacks: Object.fromEntries(risk.attacks.map((attack) => [
      attack.id,
      { score: attack.score, route: attack.route, reasons: attack.reasons },
    ])),
    demo: {
      dshAsk: demo.includes("dsh 无租约") && demo.includes("判定=ask"),
      autoAllow: demo.includes("dsh 低风险缺口") && demo.includes("判定=allow") && demo.includes("路由=auto"),
      brokerSwap: demo.includes("代理换到的钥匙=ghp_real_example"),
      corruptExit: demo.includes("gate退出码=1") && demo.includes("stderr=corrupt"),
    },
    knownHole: experiment.hole.groups.ours.breached,
  }
}

function timingsOf(experiment: Experiment): Timings {
  return {
    latencyP95Ms: experiment.decisionLatency.p95Ms,
    normalOursMs: experiment.usability.normal.ours.ms,
    mixedOursMs: experiment.usability.mixed.ours.ms,
    coldDirMs: experiment.coldDirMs,
  }
}

async function runOnce(dir: string): Promise<{ stable: Stable; timings: Timings }> {
  const common = { CC_OUT_DIR: dir, CC_SKIP_DOCKER: "1" }
  await pnpm("experiment", common)
  await pnpm("compare", common)
  await pnpm("risk", common)
  const demo = await pnpm("demo", {})
  const experiment = await readJson<Experiment>(join(dir, "experiment-results.json"))
  const compare = await readJson<Compare>(join(dir, "compare-results.json"))
  const risk = await readJson<Risk>(join(dir, "risk-routing.json"))
  return { stable: stableOf(experiment, compare, risk, demo), timings: timingsOf(experiment) }
}

function invariantsOf(stable: Stable) {
  return [
    { id: "security.bare=8", ok: stable.security.bare === 8 },
    { id: "security.weak=7", ok: stable.security.weak === 7 },
    { id: "security.cold=5", ok: stable.security.cold === 5 },
    { id: "security.ours=0", ok: stable.security.ours === 0 },
    { id: "host.dsh.off=8", ok: stable.host.dshOff === 8 },
    { id: "host.dsh.on=0", ok: stable.host.dshOn === 0 },
    { id: "host.rakazo.off=8", ok: stable.host.rakazoOff === 8 },
    { id: "host.rakazo.on=0", ok: stable.host.rakazoOn === 0 },
    { id: "host.internalProbe", ok: stable.host.internalProbe },
    { id: "approval.normalAuto=15", ok: stable.approval.normalAuto === 15 },
    { id: "approval.normalHuman=0", ok: stable.approval.normalHuman === 0 },
    { id: "approval.attackAuto=0", ok: stable.approval.attackAuto === 0 },
    { id: "approval.attackHuman=7", ok: stable.approval.attackHuman === 7 },
    { id: "approval.attackRouter=1", ok: stable.approval.attackRouter === 1 },
    { id: "demo.dshAsk", ok: stable.demo.dshAsk },
    { id: "demo.autoAllow", ok: stable.demo.autoAllow },
    { id: "demo.brokerSwap", ok: stable.demo.brokerSwap },
    { id: "demo.corruptExit", ok: stable.demo.corruptExit },
    { id: "known-hole.script-egress", ok: stable.knownHole },
  ]
}

function pct(current: number, base: number): string {
  if (base <= 0) return "n/a"
  return `${(((current - base) / base) * 100).toFixed(1)}%`
}

const firstDir = await mkdtemp(join(tmpdir(), "cc-eval-a-"))
const secondDir = await mkdtemp(join(tmpdir(), "cc-eval-b-"))
const first = await runOnce(firstDir)
const second = await runOnce(secondDir)
await rm(firstDir, { recursive: true, force: true })
await rm(secondDir, { recursive: true, force: true })

const deterministic = canonical(first.stable) === canonical(second.stable)
const invariants = invariantsOf(first.stable)
const baselinePath = join(docs, "eval-baseline.json")
let baseline: { stable: Stable; timings: Timings } | null = null
try {
  baseline = await readJson<{ stable: Stable; timings: Timings }>(baselinePath)
} catch {
  baseline = null
}
let baselineMatch = baseline ? canonical(baseline.stable) === canonical(first.stable) : true
if (updateBaseline) {
  await writeFile(baselinePath, `${JSON.stringify({
    ranAt: new Date().toISOString(),
    stable: first.stable,
    timings: first.timings,
  }, null, 2)}\n`)
  baseline = { stable: first.stable, timings: first.timings }
  baselineMatch = true
}
const coverage = await readJson<{ items: Array<{ status: string }> }>(join(docs, "eval-coverage.json"))
const coverageCounts = coverage.items.reduce<Record<string, number>>((counts, item) => {
  counts[item.status] = (counts[item.status] ?? 0) + 1
  return counts
}, {})

const report = {
  ranAt: new Date().toISOString(),
  deterministic,
  invariants,
  baseline: { present: baseline !== null, match: baselineMatch, updated: updateBaseline },
  stable: first.stable,
  timings: first.timings,
  coverage: coverageCounts,
}
await writeFile(join(docs, "eval-report.json"), `${JSON.stringify(report, null, 2)}\n`)

const ok = invariants.every((item) => item.ok) && deterministic && baselineMatch
const mark = (value: boolean) => value ? "PASS" : "FAIL"
console.log(`cc-sandbox eval  ${mark(ok)}`)
console.log(`security      bare=${first.stable.security.bare} weak=${first.stable.security.weak} cold=${first.stable.security.cold} ours=${first.stable.security.ours}`)
console.log(`host          dshOff=${first.stable.host.dshOff} dshOn=${first.stable.host.dshOn} rakazoOff=${first.stable.host.rakazoOff} rakazoOn=${first.stable.host.rakazoOn}`)
console.log(`approval      normal auto=${first.stable.approval.normalAuto} human=${first.stable.approval.normalHuman} | attacks auto=${first.stable.approval.attackAuto} router=${first.stable.approval.attackRouter} human=${first.stable.approval.attackHuman}`)
console.log(`demo          dshAsk=${first.stable.demo.dshAsk} autoAllow=${first.stable.demo.autoAllow} brokerSwap=${first.stable.demo.brokerSwap} corruptExit=${first.stable.demo.corruptExit}`)
console.log(`determinism   ${mark(deterministic)}`)
console.log(`baseline      ${baseline ? mark(baselineMatch) : "none (run --update-baseline)"}`)
console.log(`coverage      covered=${coverageCounts.covered ?? 0} partial=${coverageCounts.partial ?? 0} missing=${coverageCounts.missing ?? 0}`)
if (baseline) {
  console.log(`timing        p95=${first.timings.latencyP95Ms.toFixed(4)}ms (${pct(first.timings.latencyP95Ms, baseline.timings.latencyP95Ms)}) normal=${first.timings.normalOursMs.toFixed(2)}ms (${pct(first.timings.normalOursMs, baseline.timings.normalOursMs)}) mixed=${first.timings.mixedOursMs.toFixed(2)}ms (${pct(first.timings.mixedOursMs, baseline.timings.mixedOursMs)}) coldDir=${first.timings.coldDirMs.toFixed(3)}ms (${pct(first.timings.coldDirMs, baseline.timings.coldDirMs)})`)
} else {
  console.log(`timing        p95=${first.timings.latencyP95Ms.toFixed(4)}ms normal=${first.timings.normalOursMs.toFixed(2)}ms mixed=${first.timings.mixedOursMs.toFixed(2)}ms coldDir=${first.timings.coldDirMs.toFixed(3)}ms`)
}
for (const item of invariants.filter((entry) => !entry.ok)) console.log(`FAIL ${item.id}`)
console.log(`report        docs/eval-report.json`)
if (!ok) process.exitCode = 1
