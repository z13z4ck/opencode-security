import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { formatJson, formatMarkdown, formatSarif, scanWorkspace } from "../scanner.js";
async function fixture() {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "opencode-security-test-"));
    await fs.mkdir(path.join(dir, "src"), { recursive: true });
    await fs.mkdir(path.join(dir, "k8s"), { recursive: true });
    await fs.mkdir(path.join(dir, ".github/workflows"), { recursive: true });
    await fs.mkdir(path.join(dir, "node_modules/evil"), { recursive: true });
    await fs.writeFile(path.join(dir, "package.json"), JSON.stringify({ name: "fixture", dependencies: { express: "4.18.0" } }));
    await fs.writeFile(path.join(dir, ".env"), "API_KEY=super-secret-value-123\nDB_PASSWORD=hunter2hunter2\n");
    await fs.writeFile(path.join(dir, "src/app.js"), [
        "const express = require('express')",
        "const password = 'super-secret-password-123'",
        "app.get('/run', (req, res) => { res.send(eval(req.query.code)) })",
        "const key = 'AKIAIOSFODNN7EXAMPLE'",
        "fetch(url, { rejectUnauthorized: false })",
        "db.query('SELECT * FROM users WHERE id = ' + req.query.id)",
    ].join("\n"));
    await fs.writeFile(path.join(dir, "src/safe.js"), "export const add = (a, b) => a + b\n");
    await fs.writeFile(path.join(dir, "Dockerfile"), "FROM node:latest\nUSER root\nCMD ['node','app.js']\n");
    await fs.writeFile(path.join(dir, "k8s/pod.yaml"), "spec:\n  containers:\n    - name: web\n      securityContext:\n        privileged: true\n        allowPrivilegeEscalation: true\n");
    await fs.writeFile(path.join(dir, "main.tf"), 'resource "aws_security_group_rule" "ssh" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n');
    await fs.writeFile(path.join(dir, ".github/workflows/ci.yml"), "on:\n  pull_request_target:\npermissions: write-all\n");
    await fs.writeFile(path.join(dir, "node_modules/evil/secret.js"), "const password = 'ignored-because-node-modules'\n");
    await fs.writeFile(path.join(dir, "binary.bin"), Buffer.from([0, 1, 2, 3, 4]));
    return dir;
}
test("scanWorkspace finds secrets, code issues, IaC and manifests", async () => {
    const dir = await fixture();
    try {
        const result = await scanWorkspace(dir, { skipDirs: ["node_modules"], runExternal: false });
        const rules = new Set(result.findings.map((finding) => finding.rule));
        for (const expected of [
            "env-file-committed",
            "secret-assignment",
            "secret-aws-access-key",
            "js-eval",
            "insecure-tls",
            "sql-string-interpolation",
            "docker-user-root",
            "docker-latest-tag",
            "k8s-privileged",
            "k8s-privilege-escalation",
            "terraform-open-ingress",
            "gha-pull-request-target",
            "gha-write-all",
        ]) {
            assert.ok(rules.has(expected), `missing rule ${expected}; got: ${[...rules].join(", ")}`);
        }
        assert.equal(rules.has("secret-assignment") && result.findings.some((f) => f.file.startsWith("node_modules/")), false);
        assert.ok(result.manifests.some((manifest) => manifest.file === "package.json" && manifest.ecosystem === "npm"));
        const leaked = JSON.stringify(result.findings);
        assert.equal(leaked.includes("super-secret-password-123"), false);
        assert.equal(leaked.includes("AKIAIOSFODNN7EXAMPLE"), false);
        assert.equal(leaked.includes("hunter2hunter2"), false);
        assert.ok(result.findings.every((finding) => finding.file !== "binary.bin"));
        assert.ok(result.findings.every((finding) => !finding.evidence.includes("\n")));
        const markdown = formatMarkdown(result);
        assert.ok(markdown.includes("Security scan"));
        assert.ok(markdown.includes("secret-aws-access-key"));
        assert.ok(markdown.includes("Dependency manifests"));
        assert.ok(markdown.includes("npm audit"));
        const json = JSON.parse(formatJson(result));
        assert.equal(json.findings.length, result.findings.length);
        const sarif = JSON.parse(formatSarif(result));
        assert.equal(sarif.version, "2.1.0");
        assert.equal(sarif.runs[0].tool.driver.name, "opencode-security");
        assert.equal(sarif.runs[0].results.length, result.findings.length);
        assert.ok(sarif.runs[0].tool.driver.rules.length > 0);
        const first = sarif.runs[0].results[0];
        assert.ok(first.locations[0].physicalLocation.artifactLocation.uri);
        assert.ok(first.locations[0].physicalLocation.region.startLine >= 1);
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
});
test("scanWorkspace returns no findings for a clean directory", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "opencode-security-clean-"));
    try {
        await fs.writeFile(path.join(dir, "hello.ts"), "export function greet(name: string) { return `hello ${name}` }\n");
        const result = await scanWorkspace(dir, { runExternal: false });
        assert.equal(result.findings.length, 0);
        assert.equal(result.scannedFiles, 1);
        assert.ok(formatMarkdown(result).includes("No rule-based findings"));
    }
    finally {
        await fs.rm(dir, { recursive: true, force: true });
    }
});
