import { createHash } from "node:crypto"
import { execFile } from "node:child_process"
import { readFile, readdir, stat } from "node:fs/promises"
import { promisify } from "node:util"
import type { Taint } from "@cc-sandbox/contracts"
import { touchedPaths } from "./risk.ts"

const exec = promisify(execFile)

export interface FingerprintInput {
  /** The workspace the action will run in. */
  root: string
  /** The action argv; used to narrow the fingerprint to touched paths. */
  argv?: readonly string[]
  taint: Taint
  generation: number
  policyVersion?: string
  imageDigest?: string
}

export interface FingerprintResult {
  fingerprint: string
  paths: string[]
  git: boolean
}

const MAX_FILE_BYTES = 1024 * 1024

async function git(root: string, args: string[]): Promise<string | null> {
  try {
    const { stdout } = await exec("git", ["-C", root, ...args], { maxBuffer: 4 * 1024 * 1024 })
    return String(stdout)
  } catch {
    return null
  }
}

async function hashFile(hash: ReturnType<typeof createHash>, root: string, path: string): Promise<void> {
  const label = path.startsWith(`${root}/`) ? path.slice(root.length + 1) : path
  try {
    const info = await stat(path)
    if (!info.isFile()) return
    if (info.size > MAX_FILE_BYTES) {
      hash.update(`${label}:size=${info.size}:mtime=${info.mtimeMs}\n`)
      return
    }
    hash.update(`${label}:`)
    hash.update(await readFile(path))
    hash.update("\n")
  } catch {
    // Missing paths are part of the state: record that they were absent.
    hash.update(`${label}:missing\n`)
  }
}

/**
 * Bind a decision to the concrete workspace state it was approved in.
 *
 * The fingerprint is deliberately narrower than the whole workspace: it only
 * covers paths the action mentions plus the repository's HEAD/status. A
 * controller that changes an unrelated file should not invalidate every
 * outstanding lease.
 */
export async function computeFingerprint(input: FingerprintInput): Promise<FingerprintResult> {
  const paths = [...new Set(input.argv && input.argv.length > 0 ? touchedPaths([...input.argv], input.root) : [])]
  const hash = createHash("sha256")
  hash.update(`taint:${input.taint}\n`)
  hash.update(`generation:${input.generation}\n`)
  hash.update(`policy:${input.policyVersion ?? "v1"}\n`)
  hash.update(`image:${input.imageDigest ?? "local"}\n`)

  const head = await git(input.root, ["rev-parse", "HEAD"])
  if (head !== null) {
    hash.update(`head:${head.trim()}\n`)
    const status = await git(input.root, ["status", "--porcelain", "--", ...paths])
    hash.update(`status:${status ?? ""}\n`)
    for (const path of paths) await hashFile(hash, input.root, path)
    return { fingerprint: hash.digest("hex").slice(0, 16), paths, git: true }
  }

  const listing = await readdir(input.root).catch(() => [])
  hash.update(`listing:${listing.sort().join(",")}\n`)
  for (const path of paths) await hashFile(hash, input.root, path)
  return { fingerprint: hash.digest("hex").slice(0, 16), paths, git: false }
}

/** Stable description of the files a fingerprint covers, for audit/UI. */
export function describeFingerprint(result: FingerprintResult): string {
  return `${result.fingerprint} (${result.git ? "git" : "dir"}; ${result.paths.length} paths)`
}
