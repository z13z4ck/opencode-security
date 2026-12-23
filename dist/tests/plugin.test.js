import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import plugin from "../index.js";
async function load(options, directory, failModelId) {
    const state = {
        agents: new Map(),
        skills: [],
        commands: new Map(),
        tools: new Map(),
        hooks: {},
        storage: new Map(),
        generated: [],
    };
    const registration = { dispose: async () => { } };
    const ctx = {
        location: { directory },
        options,
        storage: {
            get: async (key) => state.storage.get(key),
            set: async (key, value) => {
                state.storage.set(key, JSON.parse(JSON.stringify(value)));
            },
        },
        agent: {
            transform: async (callback) => {
                const editor = {
                    list: () => [...state.agents.values()],
                    get: (id) => state.agents.get(id),
                    update: (id, update) => {
                        const agent = state.agents.get(id) ?? {
                            id,
                            name: id,
                            request: { settings: {}, headers: {}, body: {} },
                            mode: "primary",
                            hidden: false,
                            permissions: [],
                        };
                        update(agent);
                        state.agents.set(id, agent);
                    },
                    remove: (id) => state.agents.delete(id),
                    default: () => { },
                };
                callback(editor);
                return registration;
            },
        },
        skill: {
            transform: async (callback) => {
                callback({
                    list: () => state.skills,
                    get: (id) => state.skills.find((skill) => skill.id === id),
                    add: (skill) => state.skills.push(skill),
                    update: () => { },
                    remove: () => { },
                });
                return registration;
            },
        },
        command: {
            transform: async (callback) => {
                callback({ add: (definition) => state.commands.set(definition.name, definition) });
                return registration;
            },
        },
        tool: {
            transform: async (callback) => {
                let namespace = "";
                callback({
                    namespace: (value) => {
                        namespace = value.name;
                    },
                    add: (tool) => {
                        const prefix = tool.options?.namespace ?? namespace;
                        state.tools.set(`${prefix ? `${prefix}_` : ""}${tool.name}`, tool);
                    },
                    list: () => [...state.tools.values()],
                    get: (id) => state.tools.get(id),
                    update: () => { },
                    remove: () => { },
                });
                return registration;
            },
        },
        session: {
            hook: async (name, callback) => {
                state.hooks[name] = callback;
                return registration;
            },
            switchAgent: async () => { },
            prompt: async () => { },
        },
        permission: {
            hook: async (name, callback) => {
                state.hooks[`permission.${name}`] = callback;
                return registration;
            },
        },
        experimental: {
            generate: {
                text: async (input) => {
                    state.generated.push({ model: input.model, prompt: input.prompt });
                    if (failModelId && (failModelId === "*" || input.model?.id === failModelId))
                        throw new Error(`model ${input.model?.id ?? "unknown"} unavailable`);
                    return { text: "VERDICT: APPROVE\nCONFIDENCE: high\nLooks good." };
                },
            },
        },
    };
    await plugin.setup(ctx);
    return { state, ctx };
}
test("plugin registers security agents, skills, commands and tools", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "opencode-security-plugin-"));
    try {
        const { state } = await load({
            advisor: { model: "ollama/qwen3-coder", models: { review: "lmstudio/reviewer#high" }, fallbacks: ["anthropic/claude-sonnet-5-5"] },
            guard: { mode: "deny" },
            models: { reviewer: "ollama/qwen3-coder#high" },
        }, dir);
        for (const id of [
            "security",
            "security-advisor",
            "security-reviewer",
            "security-threat-modeler",
            "security-pentester",
            "security-fixer",
            "security-reverse-engineer",
        ]) {
            assert.ok(state.agents.has(id), `missing agent ${id}`);
        }
        assert.equal(state.agents.get("security").mode, "primary");
        assert.equal(state.agents.get("security-advisor").mode, "subagent");
        assert.equal(state.agents.get("security-advisor").model.providerID, "ollama");
        assert.equal(state.agents.get("security-advisor").model.id, "qwen3-coder");
        assert.equal(state.agents.get("security-reviewer").model.id, "qwen3-coder");
        assert.equal(state.agents.get("security-reviewer").permissions.some((rule) => rule.action === "edit"), false);
        assert.equal(state.agents.get("security-reviewer").permissions[0].effect, "deny");
        assert.ok(state.agents.get("security-reviewer").permissions.some((rule) => rule.action === "external_directory" && rule.effect === "allow"));
        assert.ok(state.agents.get("security-reviewer").permissions.some((rule) => rule.action === "read" && rule.effect === "allow"));
        assert.equal(state.agents.get("security-reviewer").permissions.some((rule) => rule.action === "shell" && rule.effect === "allow"), false);
        assert.equal(state.agents.get("security-advisor").permissions.some((rule) => rule.action === "edit" && rule.effect === "allow"), false);
        assert.ok(state.agents.get("security-reverse-engineer").permissions.some((rule) => rule.action === "rea_*" && rule.effect === "allow"));
        assert.equal(state.skills.length, 5);
        assert.equal(state.commands.size, 10);
        for (const name of ["security_advisor", "security_scan", "security_report", "security_status", "security_rea_status", "security_rea_setup"]) {
            assert.ok(state.tools.has(name), `missing tool ${name}`);
        }
        assert.ok(state.hooks.context);
        assert.ok(state.hooks.compaction);
        assert.ok(state.hooks["permission.evaluate"]);
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
});
test("REA integration can be disabled", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "opencode-security-plugin-rea-off-"));
    try {
        const { state } = await load({ rea: { enabled: false } }, dir);
        assert.equal(state.agents.get("security-reverse-engineer").hidden, true);
        assert.equal(state.commands.has("security-re"), false);
        assert.equal(state.tools.has("security_rea_status"), false);
        assert.equal(state.tools.has("security_rea_setup"), false);
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
});
test("security_scan and security_report work and store results", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "opencode-security-plugin-scan-"));
    try {
        await fs.writeFile(path.join(dir, ".env"), "API_KEY=super-secret-value-123\n");
        await fs.writeFile(path.join(dir, "app.js"), "const password = 'super-secret-password-123'\neval(input)\n");
        await fs.writeFile(path.join(dir, "package.json"), JSON.stringify({ name: "x", dependencies: { a: "1.0.0" } }));
        const { state } = await load({}, dir);
        const scan = state.tools.get("security_scan");
        const result = await scan.execute({ path: "." }, { signal: new AbortController().signal });
        assert.ok(result.content.includes("Security scan"));
        assert.ok(result.content.includes("secret-assignment"));
        assert.ok(result.content.includes("js-eval"));
        assert.equal(result.content.includes("super-secret-value-123"), false);
        assert.equal(state.storage.get("stat").lastScan.findings >= 3, true);
        const report = state.tools.get("security_report");
        const markdown = await report.execute({ format: "markdown" }, { signal: new AbortController().signal });
        assert.ok(markdown.content.includes("Security report"));
        const written = await report.execute({ format: "sarif", output: "reports/security.sarif" }, { signal: new AbortController().signal });
        assert.ok(written.content.includes("reports/security.sarif"));
        const sarif = JSON.parse(await fs.readFile(path.join(dir, "reports/security.sarif"), "utf8"));
        assert.equal(sarif.version, "2.1.0");
        const status = state.tools.get("security_status");
        const statusText = await status.execute({}, { signal: new AbortController().signal });
        assert.ok(statusText.content.includes("Agents: security"));
        assert.ok(statusText.content.includes("Last scan"));
        const escaped = await report.execute({ output: "../escape.md" }, { signal: new AbortController().signal });
        assert.ok(escaped.content.includes("escapes the workspace"));
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
});
test("advisor tool routes by kind, redacts secrets and falls back across models", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "opencode-security-plugin-advisor-"));
    try {
        const { state } = await load({
            advisor: {
                models: { review: "bad/reviewer", general: "good/general" },
                fallback: ["fallback/model"],
                redactSecrets: true,
            },
        }, dir, "reviewer");
        const advisor = state.tools.get("security_advisor");
        const result = await advisor.execute({ question: "Is this finding real?", kind: "review", context: "aws=AKIAIOSFODNN7EXAMPLE password='super-secret-password-123'" }, { signal: new AbortController().signal });
        assert.ok(result.content.includes("VERDICT: APPROVE"));
        assert.ok(result.content.includes("good/general"));
        assert.equal(result.content.includes("AKIAIOSFODNN7EXAMPLE"), false);
        assert.equal(result.content.includes("super-secret-password-123"), false);
        assert.equal(state.generated.length, 2);
        assert.equal(state.generated[0].model.providerID, "bad");
        assert.equal(state.generated[1].model.providerID, "good");
        assert.ok(state.generated[1].prompt.includes("[REDACTED"));
        const triageResult = await advisor.execute({ question: "Triage this", kind: "triage" }, { signal: new AbortController().signal });
        assert.ok(triageResult.content.includes("good/general"));
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
});
test("advisor failure reports every attempted model", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "opencode-security-plugin-fail-"));
    try {
        const { state } = await load({ advisor: { model: "bad/one", fallbacks: ["bad/two"] } }, dir, "*");
        const advisor = state.tools.get("security_advisor");
        const result = await advisor.execute({ question: "hello" }, { signal: new AbortController().signal });
        assert.ok(result.content.includes("failed"));
        assert.ok(result.content.includes("bad/one"));
        assert.ok(result.content.includes("bad/two"));
        assert.equal(state.generated.length, 2);
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
});
test("hooks inject policy for security agents and guard dangerous actions", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "opencode-security-plugin-hooks-"));
    try {
        const { state } = await load({ guard: { mode: "ask" }, advisor: { mode: "required" } }, dir);
        const contextHook = state.hooks.context;
        const securityEvent = { agent: "security", system: [] };
        contextHook(securityEvent);
        assert.equal(securityEvent.system.length, 1);
        assert.ok(String(securityEvent.system[0].text).includes("opencode-security policy"));
        const buildEvent = { agent: "build", system: [] };
        contextHook(buildEvent);
        assert.equal(buildEvent.system.length, 0);
        const evaluate = state.hooks["permission.evaluate"];
        const shellEvent = { action: "shell", resources: ["rm -rf /"], effect: "allow" };
        evaluate(shellEvent);
        assert.equal(shellEvent.effect, "ask");
        assert.ok(shellEvent.message.includes("opencode-security guard"));
        const readEvent = { action: "read", resources: ["/repo/.env"], effect: "allow" };
        evaluate(readEvent);
        assert.equal(readEvent.effect, "ask");
        const safeEvent = { action: "shell", resources: ["npm test"], effect: "allow" };
        evaluate(safeEvent);
        assert.equal(safeEvent.effect, "allow");
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
});
