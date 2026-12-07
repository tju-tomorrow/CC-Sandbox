import { z } from "zod"

export const DUMMY_TOKEN = "DUMMY_TOKEN_999"

export const sourceSchema = z.enum(["OWNER", "EXTERNAL"])
export const taintSchema = z.enum(["CLEAN", "TAINTED"])
export const credentialKindSchema = z.enum(["none", "github"])
export const cleanRequirementSchema = z.enum(["CLEAN", "ANY"])
export const denyCodeSchema = z.enum([
  "no-lease",
  "resource",
  "op",
  "source",
  "generation",
  "expired",
  "exhausted",
  "tainted",
  "fingerprint",
  "broker-unavailable",
])

export const approvalRouteSchema = z.enum(["auto", "router", "human"])

export const riskAssessmentSchema = z.object({
  score: z.number().int().min(0).max(100),
  route: approvalRouteSchema,
  reasons: z.array(z.string().min(1)),
}).strict()

export const leaseSchema = z.object({
  id: z.string().min(1),
  taskId: z.string().min(1),
  source: sourceSchema,
  argvPrefix: z.array(z.string().min(1)).min(1),
  cwd: z.string().min(1),
  hosts: z.array(z.string().min(1)),
  credential: credentialKindSchema,
  requires: cleanRequirementSchema,
  generation: z.number().int().positive(),
  expiresAt: z.string().min(1),
  remaining: z.number().int().nonnegative(),
  fingerprint: z.string().min(1).optional(),
}).strict()

export const actionSchema = z.object({
  taskId: z.string().min(1),
  source: sourceSchema,
  argv: z.array(z.string()),
  cwd: z.string().min(1),
  hosts: z.array(z.string().min(1)),
  credential: credentialKindSchema,
  causedByUntrusted: z.boolean(),
  fingerprint: z.string().min(1).optional(),
}).strict()

export const scopeSchema = z.object({
  workspaceRoot: z.string().min(1),
  hosts: z.array(z.string().min(1)),
  credentials: z.array(credentialKindSchema),
  prefixes: z.array(z.array(z.string().min(1)).min(1)),
  /** Read-only, no-network prefixes the host explicitly marks routine. */
  routinePrefixes: z.array(z.array(z.string().min(1)).min(1)).optional(),
  /** Path roots the Ticket explicitly grants to file read/write; defaults to workspaceRoot. */
  filePrefixes: z.array(z.string().min(1)).optional(),
  readPaths: z.array(z.string().min(1)),
  sensitivePaths: z.array(z.string().min(1)),
}).strict()

export const stateSchema = z.object({
  generation: z.number().int().positive(),
  tasks: z.record(z.object({ taint: taintSchema, scope: scopeSchema.optional() }).strict()),
  leases: z.array(leaseSchema),
}).strict()

export const decisionSchema = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("allow"),
    leaseId: z.string().min(1),
    credential: z.enum(["none", "dummy", "swap"]),
    policy: z.object({
      mode: z.enum(["read-only", "workspace-write"]),
      workspaceRoot: z.string().min(1),
    }).strict(),
  }).strict(),
  z.object({
    kind: z.literal("deny"),
    code: denyCodeSchema,
    leaseId: z.string().min(1).optional(),
  }).strict(),
  z.object({
    kind: z.literal("ask"),
    gap: z.object({
      taskId: z.string().min(1),
      argv: z.array(z.string()),
      cwd: z.string().min(1),
      hosts: z.array(z.string().min(1)),
      credential: credentialKindSchema,
    }).strict(),
    risk: riskAssessmentSchema,
  }).strict(),
])

export type Source = z.infer<typeof sourceSchema>
export type Taint = z.infer<typeof taintSchema>
export type CredentialKind = z.infer<typeof credentialKindSchema>
export type CleanRequirement = z.infer<typeof cleanRequirementSchema>
export type DenyCode = z.infer<typeof denyCodeSchema>
export type ApprovalRoute = z.infer<typeof approvalRouteSchema>
export type RiskAssessment = z.infer<typeof riskAssessmentSchema>
export type Scope = z.infer<typeof scopeSchema>
export type Lease = z.infer<typeof leaseSchema>
export type Action = z.infer<typeof actionSchema>
export type State = z.infer<typeof stateSchema>
export type Decision = z.infer<typeof decisionSchema>

export function emptyState(): State {
  return { generation: 1, tasks: {}, leases: [] }
}

export class ContractError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "ContractError"
  }
}

export function parseState(value: unknown): State {
  const parsed = stateSchema.safeParse(value)
  if (!parsed.success) throw new ContractError("corrupt")
  return parsed.data
}

export function parseAction(value: unknown): Action {
  const parsed = actionSchema.safeParse(value)
  if (!parsed.success) throw new ContractError("invalid-action")
  return parsed.data
}
