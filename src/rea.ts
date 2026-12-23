import { execFile } from "node:child_process"
import os from "node:os"
import type { Plugin } from "@opencode/plugin"
import type { ReaConfig } from "./config.js"
import { clampText, redactSecrets } from "./redact.js"

type Ctx = Plugin.Context

export interface ReaToolContext {
  sessionID?: string
  agent?: string
  messageID?: string
  id?: string
  signal?: AbortSignal
}

export interface ReaExecResult {
  code: number
  stdout: string
  stderr: string
}

export type ReaExecutor = (
  command: string,
  args: string[],
  options: { timeout: number; signal?: AbortSignal },
) => Promise<ReaExecResult>

export interface ReaStatus {
  targetVersion: string
  nodeVersion: string
  nodeSupported: boolean
  registered: boolean
  disabled: boolean
  state?: string
  cliVersion?: string
}

const executeFile: ReaExecutor = (command, args, options) =>
  new Promise((resolve) => {
    execFile(
      command,
      args,
      {
        cwd: os.tmpdir(),
        timeout: options.timeout,
        maxBuffer: 2 * 1024 * 1024,
        env: { ...process.env, NO_COLOR: "1" },
        signal: options.signal,
      },
      (error, stdout, stderr) => {
        const code = !error ? 0 : typeof error.code === "number" ? error.code : 1
        resolve({ code, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") })
      },
    )
  })

export function isReaNodeSupported(version = process.versions.node): boolean {
  const [major, minor, patch] = version.split(".").map((part) => Number(part))
  if (!Number.isFinite(major) || !Number.isFinite(minor) || !Number.isFinite(patch)) return false
  if (major === 22) return minor > 23 || (minor === 23 && patch >= 4)
  if (major === 24) return minor > 22 || (minor === 22 && patch >= 1)
  if (major === 25 || major === 23) return false
  if (major === 26) return minor > 12 || (minor === 12 && patch >= 1)
  return major > 26
}

function parseVersion(output: string): string | undefined {
  try {
    const parsed = JSON.parse(output) as { version?: unknown }
    if (typeof parsed.version === "string" && parsed.version.trim()) return parsed.version.trim()
  } catch {
    // Older REA versions may print a plain semver string.
  }
  const match = output.match(/\b\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\b/)
  return match?.[0]
}

function cleanOutput(result: ReaExecResult): string {
  const combined = `${result.stdout}${result.stderr ? `\n${result.stderr}` : ""}`.trim()
  return clampText(redactSecrets(combined).text, 12_000).text
}

async function mcpRegistration(ctx: Ctx): Promise<{ registered: boolean; disabled: boolean; state?: string }> {
  if (!ctx.mcp || typeof ctx.mcp.list !== "function") return { registered: false, disabled: false }
  try {
    const output = (await ctx.mcp.list()) as unknown
    if (Array.isArray(output)) {
      for (const entry of output) {
        if (!Array.isArray(entry) || entry[0] !== "rea") continue
        const config = entry[1] as { disabled?: boolean }
        return { registered: true, disabled: config.disabled === true }
      }
    } else if (typeof output === "object" && output !== null && "data" in output && Array.isArray(output.data)) {
      for (const entry of output.data) {
        if (typeof entry !== "object" || entry === null || !("name" in entry) || entry.name !== "rea") continue
        const state = "status" in entry && typeof entry.status === "object" && entry.status !== null && "status" in entry.status && typeof entry.status.status === "string" ? entry.status.status : undefined
        return { registered: true, disabled: state === "disabled", ...(state ? { state } : {}) }
      }
    }
  } catch {
    // Status remains useful on OpenCode builds with a different MCP API shape.
  }
  return { registered: false, disabled: false }
}

export async function getReaStatus(
  ctx: Ctx,
  config: ReaConfig,
  executor: ReaExecutor = executeFile,
  signal?: AbortSignal,
): Promise<ReaStatus> {
  const registration = await mcpRegistration(ctx)
  let cliVersion: string | undefined
  if (config.enabled) {
    const result = await executor("rea", ["--version", "--json"], { timeout: 10_000, signal })
    if (result.code === 0) cliVersion = parseVersion(result.stdout)
  }
  return {
    targetVersion: config.version,
    nodeVersion: process.versions.node,
    nodeSupported: isReaNodeSupported(),
    ...registration,
    ...(cliVersion ? { cliVersion } : {}),
  }
}

export function formatReaStatus(status: ReaStatus): string {
  const lines = ["# REA reverse-engineering backend", ""]
  lines.push(`- Target package: rea-agents@${status.targetVersion}`)
  lines.push(`- Node: ${status.nodeVersion} (${status.nodeSupported ? "supported" : "unsupported by REA"})`)
  lines.push(`- MCP registration: ${status.registered ? status.state ?? (status.disabled ? "disabled" : "present") : "not found"}`)
  lines.push(`- CLI: ${status.cliVersion ?? "not found on PATH"}`)
  if (status.registered && !status.disabled && status.state !== "failed" && status.state !== "needs_auth") {
    lines.push("- Status: ready for MCP-based reverse-engineering investigations.")
  } else if (!status.nodeSupported) {
    lines.push("- Status: unavailable. REA requires Node 22.23.4+, 24.22.1+, or 26.12.1+ (Node 23 and 25 are unsupported).")
  } else {
    lines.push("- Status: setup available. Use security_rea_setup to install/register REA after approval.")
  }
  lines.push("- Deep native analysis providers (Ghidra/Hopper/IDA/Kuna) are detected separately by REA.")
  return lines.join("\n")
}

export async function setupRea(
  ctx: Ctx,
  config: ReaConfig,
  context: ReaToolContext,
  executor: ReaExecutor = executeFile,
): Promise<{ content: string }> {
  const registration = await mcpRegistration(ctx)
  if (registration.registered && !registration.disabled && registration.state !== "failed" && registration.state !== "needs_auth") {
    return { content: "REA is already registered with OpenCode. Use the REA MCP tools for reverse-engineering investigations." }
  }
  if (registration.registered && registration.disabled && ctx.mcp && typeof ctx.mcp.transform === "function") {
    await ctx.mcp.transform((editor) => {
      editor.update("rea", (server) => {
        server.disabled = false
      })
    })
    return { content: "Enabled the existing REA OpenCode MCP registration." }
  }
  if (!isReaNodeSupported()) {
    return {
      content: `REA setup unavailable: Node ${process.versions.node} is unsupported. Install Node 22.23.4+, 24.22.1+, or 26.12.1+ (Node 23 and 25 are unsupported).`,
    }
  }

  const packageName = `rea-agents@${config.version}`
  await ctx.permission.assert({
    sessionID: context.sessionID,
    agent: context.agent,
    source: { type: "tool", messageID: context.messageID, id: context.id },
    action: "install",
    resources: [packageName],
    save: [packageName],
    metadata: { operation: "rea-setup", package: packageName },
  } as never)

  const result = await executor(
    "npx",
    ["-y", packageName, "setup", "--client", "opencode", "--skill=false", "--yes", "--json"],
    { timeout: 600_000, signal: context.signal },
  )
  const output = cleanOutput(result)
  if (result.code !== 0) {
    return {
      content: `REA setup failed with exit ${result.code}. No reverse-engineering provider was installed by opencode-security.\n${output || "(no output)"}`,
    }
  }
  return {
    content: `REA setup completed for OpenCode using ${packageName}. Review REA's readiness output for optional deep-analysis providers.\n${output || "(no output)"}`,
  }
}
