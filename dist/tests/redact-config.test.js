import assert from "node:assert/strict";
import test from "node:test";
import { clampText, redactSecrets } from "../redact.js";
import { normalizeConfig } from "../config.js";
import { modelLabel, resolveAdvisorChain } from "../models.js";
test("redactSecrets masks common secret shapes", () => {
    const input = [
        "aws = AKIAIOSFODNN7EXAMPLE",
        "github = ghp_abcdefghijklmnopqrstuvwxyz0123456789AB",
        "password = 'super-secret-password-123'",
        "url = postgres://user:pa55word@db.internal:5432/app",
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
        "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwx",
    ].join("\n");
    const result = redactSecrets(input);
    assert.ok(result.count >= 5);
    for (const secret of [
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB",
        "super-secret-password-123",
        "pa55word",
        "abcdefghijklmnopqrstuvwxyz012345",
        "eyJhbGciOiJIUzI1NiJ9",
    ]) {
        assert.equal(result.text.includes(secret), false, `secret leaked: ${secret}\n${result.text}`);
    }
    assert.ok(result.text.includes("[REDACTED"));
    assert.ok(result.text.includes("postgres://user:[REDACTED]@db.internal"));
});
test("clampText keeps head and tail", () => {
    const text = "a".repeat(500) + "MIDDLE" + "z".repeat(500);
    const result = clampText(text, 200);
    assert.equal(result.truncated, true);
    assert.ok(result.text.length < 260);
    assert.ok(result.text.startsWith("aaa"));
    assert.ok(result.text.endsWith("zzz"));
    assert.ok(result.text.includes("truncated"));
});
test("normalizeConfig handles defaults and custom routing", () => {
    const defaults = normalizeConfig(undefined);
    assert.equal(defaults.advisor.enabled, true);
    assert.equal(defaults.advisor.mode, "advisory");
    assert.equal(defaults.advisor.role, "read-only");
    assert.equal(defaults.guard.mode, "ask");
    assert.deepEqual(defaults.rea, { enabled: true, version: "7.2.0" });
    assert.deepEqual(resolveAdvisorChain(defaults.advisor, "review"), []);
    const custom = normalizeConfig({
        advisor: {
            mode: "required",
            role: "full",
            model: "ollama/qwen3-coder",
            models: { review: { provider: "lmstudio", model: "qwen2.5-coder-32b", variant: "high" }, general: "openai/gpt-oss:20b#low" },
            fallback: ["ollama/llama3.3", { providerID: "anthropic", id: "claude-sonnet-5-5" }],
        },
        guard: { mode: "deny", sensitiveReads: false, extraPatterns: ["kubectl apply"] },
        scanner: { maxFiles: 50, external: "semgrep --json ." },
        models: { security: "anthropic/claude-sonnet-5-5", reviewer: "ollama/qwen3-coder#high" },
    });
    assert.equal(custom.advisor.mode, "required");
    assert.equal(custom.advisor.role, "full");
    assert.equal(custom.guard.mode, "deny");
    assert.equal(custom.guard.sensitiveReads, false);
    assert.deepEqual(custom.guard.extraPatterns, ["kubectl apply"]);
    assert.equal(custom.scanner.maxFiles, 50);
    assert.deepEqual(custom.scanner.external, ["semgrep --json ."]);
    assert.equal(modelLabel(resolveAdvisorChain(custom.advisor, "review")[0]), "lmstudio/qwen2.5-coder-32b#high");
    assert.equal(modelLabel(resolveAdvisorChain(custom.advisor, "triage")[0]), "openai/gpt-oss:20b#low");
    assert.deepEqual(resolveAdvisorChain(custom.advisor, "general").map(modelLabel), ["openai/gpt-oss:20b#low", "ollama/qwen3-coder", "ollama/llama3.3", "anthropic/claude-sonnet-5-5"]);
    assert.deepEqual(resolveAdvisorChain(custom.advisor, "review").map(modelLabel), [
        "lmstudio/qwen2.5-coder-32b#high",
        "openai/gpt-oss:20b#low",
        "ollama/qwen3-coder",
        "ollama/llama3.3",
        "anthropic/claude-sonnet-5-5",
    ]);
    const off = normalizeConfig({ advisor: { enabled: false }, guard: { enabled: false }, rea: { version: "latest" } });
    assert.equal(off.advisor.enabled, false);
    assert.equal(off.guard.mode, "off");
    assert.equal(off.rea.version, "7.2.0");
});
