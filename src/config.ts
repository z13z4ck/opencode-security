export type AdvisorMode = "advisory" | "required" | "off"
export type AdvisorRole = "read-only" | "full"
export type GuardMode = "ask" | "deny" | "off"

export type ModelSpec =
  | string
  | {
      providerID?: string
      id?: string
      provider?: string
      model?: string
      variant?: string
    }

export interface AdvisorConfig {
  enabled: boolean
  mode: AdvisorMode
  role: AdvisorRole
  model?: ModelSpec
  models: Record<string, ModelSpec>
  fallbacks: ModelSpec[]
  redactSecrets: boolean
  maxContextChars: number
}

export interface GuardConfig {
  enabled: boolean
  mode: GuardMode
  sensitiveReads: boolean
  extraPatterns: string[]
}

export interface ScannerConfig {
  maxFileBytes: number
  maxFiles: number
  maxFindings: number
  skipDirs: string[]
  external: string[]
}

export interface PolicyConfig {
  inject: boolean
}

export interface ReaConfig {
  enabled: boolean
  version: string
}

export interface Config {
  advisor: AdvisorConfig
  guard: GuardConfig
  scanner: ScannerConfig
  policy: PolicyConfig
  rea: ReaConfig
  /** Per-agent model overrides (advisor, security, reviewer, pentester, fixer, threat_modeler, reverse_engineer). */
  models: Record<string, ModelSpec>
}

export const ADVISOR_KINDS = ["general", "review", "threat_model", "exploit", "triage", "fix", "reverse_engineer"] as const
export type AdvisorKind = (typeof ADVISOR_KINDS)[number]

const DEFAULT_SKIP_DIRS = [
  "node_modules",
  ".git",
  "dist",
  "build",
  "vendor",
  ".venv",
  "venv",
  "__pycache__",
  ".next",
  ".nuxt",
  "target",
  "coverage",
  ".opencode",
  ".cache",
]

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

function str(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined
}

function num(value: unknown, fallback: number, min: number, max: number): number {
  const parsed = typeof value === "number" ? value : typeof value === "string" ? Number(value) : NaN
  if (!Number.isFinite(parsed)) return fallback
  return Math.min(max, Math.max(min, Math.floor(parsed)))
}

function bool(value: unknown, fallback: boolean): boolean {
  return typeof value === "boolean" ? value : fallback
}

function modelSpec(value: unknown): ModelSpec | undefined {
  if (typeof value === "string" && value.trim()) return value.trim()
  if (isRecord(value)) {
    const providerID = str(value.providerID) ?? str(value.provider)
    const id = str(value.id) ?? str(value.model)
    if (providerID && id) {
      return { providerID, id, variant: str(value.variant) }
    }
  }
  return undefined
}

function modelMap(value: unknown): Record<string, ModelSpec> {
  const out: Record<string, ModelSpec> = {}
  if (!isRecord(value)) return out
  for (const [key, raw] of Object.entries(value)) {
    const spec = modelSpec(raw)
    if (spec) out[key] = spec
  }
  return out
}

function stringArray(value: unknown): string[] {
  if (typeof value === "string") return value.trim() ? [value.trim()] : []
  if (!Array.isArray(value)) return []
  return value.filter((item): item is string => typeof item === "string" && item.trim() !== "").map((item) => item.trim())
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value) ? (value as T) : fallback
}

export function normalizeConfig(raw: unknown): Config {
  const root = isRecord(raw) ? raw : {}
  const advisorRaw = isRecord(root.advisor) ? root.advisor : {}
  const guardRaw = isRecord(root.guard) ? root.guard : {}
  const scannerRaw = isRecord(root.scanner) ? root.scanner : {}
  const reaRaw = isRecord(root.rea) ? root.rea : {}
  const policyRaw = isRecord(root.policy) ? root.policy : {}

  const enabled = bool(advisorRaw.enabled, true)
  const mode = oneOf<AdvisorMode>(advisorRaw.mode, ["advisory", "required", "off"], "advisory")
  const fallbackSource = advisorRaw.fallbacks ?? advisorRaw.fallback
  const fallbacksRaw = Array.isArray(fallbackSource) ? fallbackSource : fallbackSource !== undefined ? [fallbackSource] : []
  const fallbacks = fallbacksRaw.map(modelSpec).filter((item): item is ModelSpec => Boolean(item))

  const skipDirs = new Set(DEFAULT_SKIP_DIRS)
  for (const dir of stringArray(scannerRaw.skipDirs)) skipDirs.add(dir.replace(/^\/+|\/+$/g, ""))

  const guardEnabled = bool(guardRaw.enabled, true)
  const guardMode = guardEnabled ? oneOf<GuardMode>(guardRaw.mode, ["ask", "deny", "off"], "ask") : "off"
  const requestedReaVersion = str(reaRaw.version)
  const reaVersion = requestedReaVersion && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(requestedReaVersion) ? requestedReaVersion : "7.2.0"

  return {
    advisor: {
      enabled: enabled && mode !== "off",
      mode,
      role: oneOf<AdvisorRole>(advisorRaw.role, ["read-only", "full"], "read-only"),
      model: modelSpec(advisorRaw.model),
      models: modelMap(advisorRaw.models),
      fallbacks,
      redactSecrets: bool(advisorRaw.redactSecrets, true),
      maxContextChars: num(advisorRaw.maxContextChars, 48_000, 2_000, 400_000),
    },
    guard: {
      enabled: guardEnabled,
      mode: guardMode,
      sensitiveReads: bool(guardRaw.sensitiveReads, true),
      extraPatterns: stringArray(guardRaw.extraPatterns),
    },
    scanner: {
      maxFileBytes: num(scannerRaw.maxFileBytes, 1_000_000, 10_000, 20_000_000),
      maxFiles: num(scannerRaw.maxFiles, 5_000, 1, 100_000),
      maxFindings: num(scannerRaw.maxFindings, 500, 1, 10_000),
      skipDirs: [...skipDirs],
      external: stringArray(scannerRaw.external),
    },
    policy: {
      inject: bool(policyRaw.inject, true),
    },
    rea: {
      enabled: bool(reaRaw.enabled, true),
      version: reaVersion,
    },
    models: {
      ...modelMap(root.models),
      ...modelMap(advisorRaw.agentModels),
    },
  }
}
