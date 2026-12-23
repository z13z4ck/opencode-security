import { promises as fs } from "node:fs";
import path from "node:path";
import { Plugin, Skill } from "@opencode/plugin";
import { ADVISOR_KINDS, normalizeConfig } from "./config.js";
import { detectDangerousCommand, isSensitivePath } from "./guard.js";
import { modelLabel, resolveAdvisorChain } from "./models.js";
import { COMMANDS, SKILLS, agentSpecs, buildAdvisorPrompt, buildPolicyInjection, buildStatusText, } from "./prompts.js";
import { clampText, redactSecrets } from "./redact.js";
import { formatReaStatus, getReaStatus, setupRea } from "./rea.js";
import { formatJson, formatMarkdown, formatSarif, scanWorkspace, } from "./scanner.js";
import { advisorAgentModel, agentModel } from "./models.js";
const DEFAULT_STAT = { consults: 0 };
function errorText(error) {
    if (error instanceof Error)
        return error.message;
    return typeof error === "string" ? error : JSON.stringify(error);
}
function permissionsFor(access, key) {
    if (access === "full") {
        return [{ action: "*", resource: "*", effect: "allow" }];
    }
    const rules = [
        { action: "*", resource: "*", effect: "deny" },
        { action: "external_directory", resource: "*", effect: "allow" },
        { action: "read", resource: "*", effect: "allow" },
        { action: "glob", resource: "*", effect: "allow" },
        { action: "grep", resource: "*", effect: "allow" },
        { action: "webfetch", resource: "*", effect: "allow" },
        { action: "websearch", resource: "*", effect: "allow" },
        { action: "skill", resource: "*", effect: "allow" },
        { action: "security_*", resource: "*", effect: "allow" },
    ];
    if (key === "advisor") {
        rules.push({ action: "security_advisor", resource: "*", effect: "deny" });
    }
    if (access === "reverse-engineer") {
        rules.push({ action: "rea_*", resource: "*", effect: "allow" });
    }
    return rules;
}
async function readStat(ctx) {
    const raw = (await ctx.storage.get("stat"));
    if (!raw || typeof raw !== "object")
        return { ...DEFAULT_STAT };
    return {
        consults: typeof raw.consults === "number" ? raw.consults : 0,
        ...(raw.lastConsult ? { lastConsult: raw.lastConsult } : {}),
        ...(raw.lastScan ? { lastScan: raw.lastScan } : {}),
    };
}
async function updateStat(ctx, update) {
    const stat = await readStat(ctx);
    update(stat);
    await ctx.storage.set("stat", stat);
    return stat;
}
async function resolveScanRoot(root, requested) {
    const raw = typeof requested === "string" && requested.trim() ? requested.trim() : ".";
    const absolute = path.resolve(root, raw);
    const inside = absolute === root || absolute.startsWith(root + path.sep);
    if (!inside)
        return { error: `Path escapes the workspace: ${raw}` };
    try {
        const stat = await fs.stat(absolute);
        if (stat.isDirectory())
            return { dir: absolute, absolute };
        if (stat.isFile())
            return { dir: path.dirname(absolute), onlyFile: path.basename(absolute), absolute };
        return { error: `Not a regular file or directory: ${raw}` };
    }
    catch {
        return { error: `Path not found: ${raw}` };
    }
}
async function runScan(ctx, config, input, signal) {
    const root = ctx.location.directory;
    const target = await resolveScanRoot(root, input.path);
    if ("error" in target) {
        return {
            result: {
                root,
                scannedFiles: 0,
                skippedFiles: 0,
                truncated: false,
                findings: [],
                manifests: [],
                external: [],
                durationMs: 0,
            },
            error: target.error,
        };
    }
    let result = await scanWorkspace(target.dir, {
        maxFileBytes: config.scanner.maxFileBytes,
        maxFiles: config.scanner.maxFiles,
        maxFindings: typeof input.max_findings === "number" ? input.max_findings : config.scanner.maxFindings,
        skipDirs: config.scanner.skipDirs,
        external: config.scanner.external,
        runExternal: input.run_external !== false,
        signal,
    });
    if (target.onlyFile) {
        const wanted = target.onlyFile;
        result = {
            ...result,
            findings: result.findings.filter((finding) => finding.file === wanted),
            manifests: result.manifests.filter((manifest) => manifest.file === wanted),
        };
    }
    await ctx.storage.set("scan/latest", result);
    const counts = {};
    for (const finding of result.findings)
        counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    await updateStat(ctx, (stat) => {
        stat.lastScan = {
            at: Date.now(),
            findings: result.findings.length,
            counts,
            root: result.root,
        };
    });
    return { result };
}
function buildAdvisorContext(config, question, context) {
    let redactions = 0;
    let q = question.trim();
    let c = context?.trim();
    if (config.advisor.redactSecrets) {
        const rq = redactSecrets(q);
        q = rq.text;
        redactions += rq.count;
        if (c) {
            const rc = redactSecrets(c);
            c = rc.text;
            redactions += rc.count;
        }
    }
    let truncated = false;
    if (c) {
        const clamped = clampText(c, config.advisor.maxContextChars);
        c = clamped.text;
        truncated = clamped.truncated;
    }
    return { question: q, ...(c ? { context: c } : {}), redactions, truncated };
}
async function consultAdvisor(ctx, config, kind, question, context) {
    const prepared = buildAdvisorContext(config, question, context);
    const prompt = buildAdvisorPrompt(kind, prepared.question, prepared.context);
    const chain = resolveAdvisorChain(config.advisor, kind);
    const attempted = [];
    const generate = ctx.experimental?.generate?.text;
    if (typeof generate !== "function") {
        return { ok: false, text: "OpenCode generate API is unavailable in this version.", models: [], attempted };
    }
    if (chain.length === 0) {
        try {
            const response = await generate({ prompt });
            return { ok: true, text: response.text, models: ["(OpenCode default model)"], attempted };
        }
        catch (error) {
            attempted.push({ model: "(OpenCode default model)", error: errorText(error) });
        }
    }
    else {
        for (const model of chain) {
            try {
                const response = await generate({ model, prompt });
                return { ok: true, text: response.text, models: [modelLabel(model)], attempted };
            }
            catch (error) {
                attempted.push({ model: modelLabel(model), error: errorText(error) });
            }
        }
    }
    await updateStat(ctx, (stat) => {
        stat.consults += 1;
        stat.lastConsult = { at: Date.now(), kind, model: chain.map(modelLabel).join(" -> ") || "(default)", ok: false };
    });
    const details = attempted.map((item) => `- ${item.model}: ${item.error}`).join("\n");
    return {
        ok: false,
        text: `Advisor consultation failed for every configured model (kind: ${kind}).\n${details}\n\nCheck the model IDs and provider access in the plugin options, or configure advisor.model / advisor.fallbacks.`,
        models: chain.map(modelLabel),
        attempted,
    };
}
async function recordConsult(ctx, kind, model, ok) {
    await updateStat(ctx, (stat) => {
        stat.consults += 1;
        stat.lastConsult = { at: Date.now(), kind, model, ok };
    });
}
export default Plugin.define({
    id: "security",
    async setup(ctx) {
        const config = normalizeConfig(ctx.options);
        // ---- Agents ---------------------------------------------------------
        await ctx.agent.transform((editor) => {
            for (const spec of agentSpecs(config)) {
                const model = spec.key === "advisor" ? advisorAgentModel(config) : agentModel(config, spec.key);
                editor.update(spec.id, (agent) => {
                    agent.name = spec.name;
                    agent.description = spec.description;
                    agent.mode = spec.mode;
                    agent.system = spec.system;
                    agent.permissions = permissionsFor(spec.access, spec.key);
                    agent.color = spec.key === "advisor" ? "#e11d48" : "#0ea5e9";
                    if ((spec.key === "advisor" && !config.advisor.enabled) || (spec.key === "reverse_engineer" && !config.rea.enabled)) {
                        agent.hidden = true;
                    }
                    if (model) {
                        agent.model = model;
                    }
                });
            }
        });
        // ---- Skills ---------------------------------------------------------
        await ctx.skill.transform((editor) => {
            for (const skill of SKILLS) {
                editor.add({
                    id: Skill.ID.make(skill.id),
                    name: Skill.Name.make(skill.name),
                    description: skill.description,
                    autoinvoke: true,
                    path: path.join(ctx.location.directory, ".opencode", "security", "skills", skill.id, "SKILL.md"),
                    content: skill.content,
                });
            }
        });
        // ---- Commands -------------------------------------------------------
        await ctx.command.transform((editor) => {
            for (const command of COMMANDS) {
                if (command.name === "security-advisor" && !config.advisor.enabled)
                    continue;
                if (command.name === "security-re" && !config.rea.enabled)
                    continue;
                editor.add({
                    name: command.name,
                    description: command.description,
                    execute: async ({ sessionID, prompt, delivery }) => {
                        const args = (prompt.text ?? "").trim();
                        const text = args ? command.template.replaceAll("$ARGUMENTS", args) : command.fallback;
                        if (command.agent) {
                            try {
                                await ctx.session.switchAgent({ sessionID, agent: command.agent });
                            }
                            catch {
                                // If the agent is unavailable, still send the prompt so the user sees the issue.
                            }
                        }
                        await ctx.session.prompt({ sessionID, text, delivery });
                    },
                });
            }
        });
        // ---- Tools ----------------------------------------------------------
        await ctx.tool.transform((editor) => {
            editor.namespace({ name: "security", description: "Security workbench: configurable advisor, static scanner, reports and status." });
            if (config.advisor.enabled) {
                editor.add({
                    name: "advisor",
                    description: "Consult the configured security advisor model with fresh context. Supports per-kind model routing and automatic fallback; secrets are redacted when configured.",
                    input: {
                        type: "object",
                        properties: {
                            question: { type: "string", description: "The security question, finding or design decision to review." },
                            kind: {
                                type: "string",
                                enum: [...ADVISOR_KINDS],
                                description: "Consultation kind; selects the configured model route for that kind.",
                            },
                            context: {
                                type: "string",
                                description: "Optional evidence, code excerpt or finding text. Truncated to advisor.maxContextChars.",
                            },
                        },
                        required: ["question"],
                        additionalProperties: false,
                    },
                    options: { namespace: "security", codemode: true },
                    execute: async (rawInput) => {
                        const input = (rawInput ?? {});
                        const question = typeof input.question === "string" ? input.question.trim() : "";
                        if (!question)
                            return { content: "security_advisor: `question` is required." };
                        const kind = ADVISOR_KINDS.includes(String(input.kind))
                            ? input.kind
                            : "general";
                        const response = await consultAdvisor(ctx, config, kind, question, typeof input.context === "string" ? input.context : undefined);
                        const modelList = response.models.length > 0 ? response.models.join(" -> ") : "(none)";
                        if (response.ok) {
                            await recordConsult(ctx, kind, response.models[0] ?? modelList, true);
                            return {
                                content: `[security advisor | kind: ${kind} | model: ${response.models[0] ?? modelList}]\n\n${response.text}`,
                            };
                        }
                        return { content: `[security advisor | kind: ${kind} | failed]\n\n${response.text}` };
                    },
                });
            }
            if (config.rea.enabled) {
                editor.add({
                    name: "rea_status",
                    description: "Check whether the optional REA reverse-engineering backend is installed and registered with OpenCode. Does not download REA or analysis providers.",
                    input: { type: "object", additionalProperties: false },
                    options: { namespace: "security", codemode: true },
                    execute: async (_rawInput, context) => {
                        const status = await getReaStatus(ctx, config.rea, undefined, context.signal);
                        return { content: formatReaStatus(status) };
                    },
                });
                editor.add({
                    name: "rea_setup",
                    description: "Install/register the pinned REA reverse-engineering backend for OpenCode after permission approval. Existing registrations are reused; optional analysis providers are not installed.",
                    input: { type: "object", additionalProperties: false },
                    options: { namespace: "security", codemode: true },
                    execute: async (_rawInput, context) => setupRea(ctx, config.rea, context),
                });
            }
            editor.add({
                name: "scan",
                description: "Run the deterministic security scanner on a workspace path: secrets, injection and unsafe-code patterns, IaC/container/CI misconfigurations, dependency manifests and optional configured external scanners.",
                input: {
                    type: "object",
                    properties: {
                        path: { type: "string", description: "File or directory inside the workspace (default: workspace root)." },
                        max_findings: { type: "integer", minimum: 1, maximum: 10000 },
                        run_external: { type: "boolean", description: "Run configured scanner.external commands (default true)." },
                    },
                    additionalProperties: false,
                },
                options: { namespace: "security", codemode: true },
                execute: async (rawInput, context) => {
                    const input = (rawInput ?? {});
                    const { result, error } = await runScan(ctx, config, input, context.signal);
                    if (error)
                        return { content: `security_scan: ${error}` };
                    const tail = "\n\nLatest scan stored. Use security_report for markdown, json or sarif output.";
                    return { content: formatMarkdown(result) + tail };
                },
            });
            editor.add({
                name: "report",
                description: "Generate a security report from the latest scan (or run a fresh scan) in markdown, json or SARIF 2.1.0 format. Optionally write it to a file inside the workspace.",
                input: {
                    type: "object",
                    properties: {
                        format: { type: "string", enum: ["markdown", "json", "sarif"] },
                        scan: { type: "boolean", description: "Force a fresh scan before reporting." },
                        path: { type: "string", description: "Workspace path to scan when scan is true." },
                        output: { type: "string", description: "Optional output file path inside the workspace." },
                        max_findings: { type: "integer", minimum: 1, maximum: 10000 },
                    },
                    additionalProperties: false,
                },
                options: { namespace: "security", codemode: true },
                execute: async (rawInput, context) => {
                    const input = (rawInput ?? {});
                    const format = input.format === "json" || input.format === "sarif" ? input.format : "markdown";
                    let result;
                    if (input.scan || input.path) {
                        const scanned = await runScan(ctx, config, { path: input.path, max_findings: input.max_findings }, context.signal);
                        if (scanned.error)
                            return { content: `security_report: ${scanned.error}` };
                        result = scanned.result;
                    }
                    else {
                        const stored = (await ctx.storage.get("scan/latest"));
                        if (stored && Array.isArray(stored.findings))
                            result = stored;
                    }
                    if (!result) {
                        const scanned = await runScan(ctx, config, { path: input.path, max_findings: input.max_findings }, context.signal);
                        if (scanned.error)
                            return { content: `security_report: ${scanned.error}` };
                        result = scanned.result;
                    }
                    const content = format === "json" ? formatJson(result) : format === "sarif" ? formatSarif(result) : formatMarkdown(result, "Security report");
                    if (input.output && input.output.trim()) {
                        const root = ctx.location.directory;
                        const outputPath = path.resolve(root, input.output.trim());
                        if (!(outputPath === root || outputPath.startsWith(root + path.sep))) {
                            return { content: `security_report: output path escapes the workspace: ${input.output}` };
                        }
                        await fs.mkdir(path.dirname(outputPath), { recursive: true });
                        await fs.writeFile(outputPath, content, "utf8");
                        const counts = result.findings.reduce((acc, finding) => {
                            acc[finding.severity] = (acc[finding.severity] ?? 0) + 1;
                            return acc;
                        }, {});
                        return {
                            content: `Wrote ${format} report (${result.findings.length} finding(s): ${Object.entries(counts)
                                .map(([k, v]) => `${k} ${v}`)
                                .join(", ") || "none"}) to ${path.relative(root, outputPath)}.`,
                        };
                    }
                    return { content: clampText(content, 120_000).text };
                },
            });
            editor.add({
                name: "status",
                description: "Show opencode-security configuration: agents, advisor model routing, guard mode, last scan and consult counters.",
                input: {
                    type: "object",
                    properties: { verbose: { type: "boolean" } },
                    additionalProperties: false,
                },
                options: { namespace: "security", codemode: true },
                execute: async () => {
                    const stat = await readStat(ctx);
                    return { content: buildStatusText(config, stat) };
                },
            });
        });
        // ---- Policy injection ----------------------------------------------
        if (config.policy.inject) {
            const injectPolicy = (event) => {
                if (typeof event.agent !== "string" || !event.agent.startsWith("security"))
                    return;
                event.system.push({ type: "text", text: buildPolicyInjection(config) });
            };
            await ctx.session.hook("context", injectPolicy);
            await ctx.session.hook("compaction", injectPolicy);
        }
        // ---- Guardrails -----------------------------------------------------
        if (config.guard.enabled && config.guard.mode !== "off") {
            await ctx.permission.hook("evaluate", (event) => {
                if (event.effect === "deny")
                    return;
                const action = String(event.action).toLowerCase();
                const resources = event.resources ?? [];
                if (action === "shell" || action === "bash" || action === "execute") {
                    for (const resource of resources) {
                        const command = typeof resource === "string" ? resource : JSON.stringify(resource);
                        const match = detectDangerousCommand(command, config.guard.extraPatterns);
                        if (match) {
                            event.effect = config.guard.mode === "deny" ? "deny" : "ask";
                            event.message = `opencode-security guard (${match.rule}): ${match.reason}. Confirm this command is intended before allowing it.`;
                            return;
                        }
                    }
                }
                if (config.guard.sensitiveReads && action === "read") {
                    for (const resource of resources) {
                        if (typeof resource !== "string")
                            continue;
                        if (isSensitivePath(resource)) {
                            if (event.effect === "allow")
                                event.effect = "ask";
                            event.message = `opencode-security guard: reading sensitive file ${resource} may expose credentials. Allow only if needed and redact values in output.`;
                            return;
                        }
                    }
                }
            });
        }
        return () => {
            // Registrations are disposed by OpenCode when the plugin unloads.
        };
    },
});
