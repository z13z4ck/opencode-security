import assert from "node:assert/strict"
import test from "node:test"
import { formatReaStatus, getReaStatus, isReaNodeSupported, setupRea, type ReaExecResult } from "../rea.js"
import { normalizeConfig } from "../config.js"

const config = normalizeConfig(undefined).rea

function result(code: number, stdout = "", stderr = ""): ReaExecResult {
  return { code, stdout, stderr }
}

test("REA runtime gate matches supported Node releases", () => {
  for (const version of ["22.23.4", "22.30.0", "24.22.1", "26.12.1", "26.15.1", "27.0.0"]) {
    assert.equal(isReaNodeSupported(version), true, version)
  }
  for (const version of ["20.19.0", "22.23.3", "23.0.0", "24.22.0", "25.0.0", "26.12.0", "not-a-version"]) {
    assert.equal(isReaNodeSupported(version), false, version)
  }
})

test("REA status reads OpenCode MCP state and CLI version", async () => {
  const ctx: any = {
    mcp: {
      list: async () => ({ data: [{ name: "rea", status: { status: "connected" } }] }),
    },
  }
  const status = await getReaStatus(ctx, config, async () => result(0, JSON.stringify({ version: "7.2.0" })))
  assert.equal(status.registered, true)
  assert.equal(status.state, "connected")
  assert.equal(status.cliVersion, "7.2.0")
  assert.ok(formatReaStatus(status).includes("ready for MCP-based reverse-engineering"))
})

test("REA setup requests permission and uses the pinned official OpenCode setup", async () => {
  const calls: Array<{ command: string; args: string[] }> = []
  const permissions: unknown[] = []
  const ctx: any = {
    mcp: { list: async () => ({ data: [] }) },
    permission: { assert: async (input: unknown) => permissions.push(input) },
  }
  const response = await setupRea(
    ctx,
    config,
    { sessionID: "session", agent: "security", messageID: "message", id: "tool" },
    async (command, args) => {
      calls.push({ command, args })
      if (command === "rea") return result(1, "", "not found")
      return result(0, JSON.stringify({ status: "complete" }))
    },
  )
  assert.equal(permissions.length, 1)
  assert.deepEqual(calls, [
    {
      command: "npx",
      args: ["-y", "rea-agents@7.2.0", "setup", "--client", "opencode", "--skill=false", "--yes", "--json"],
    },
  ])
  assert.ok(response.content.includes("REA setup completed"))
})

test("REA setup reuses a healthy existing registration", async () => {
  const ctx: any = {
    mcp: { list: async () => ({ data: [{ name: "rea", status: { status: "connected" } }] }) },
  }
  let setups = 0
  const response = await setupRea(ctx, config, {}, async (command) => {
    if (command === "rea") return result(0, "7.2.0")
    setups += 1
    return result(0)
  })
  assert.equal(setups, 0)
  assert.ok(response.content.includes("already registered"))
})

test("REA setup re-enables a disabled existing registration without downloading", async () => {
  let enabled = false
  const ctx: any = {
    mcp: {
      list: async () => ({ data: [{ name: "rea", status: { status: "disabled" } }] }),
      transform: async (callback: (editor: any) => void) => {
        callback({
          update: (_name: string, update: (server: any) => void) => {
            const server: any = {}
            update(server)
            enabled = server.disabled === false
          },
        })
      },
    },
  }
  const response = await setupRea(ctx, config, {}, async () => {
    throw new Error("must not execute")
  })
  assert.equal(enabled, true)
  assert.ok(response.content.includes("Enabled"))
})
