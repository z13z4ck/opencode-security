import { exec } from "node:child_process";
import { promises as fs } from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { redactSecrets } from "./redact.js";
import { trimEvidence } from "./guard.js";
const execAsync = promisify(exec);
const RULES = [
    // ---- Secrets -----------------------------------------------------------
    {
        id: "secret-private-key",
        category: "secrets",
        severity: "critical",
        confidence: "high",
        title: "Private key material in source",
        message: "A PEM private key block was found in a repository file.",
        remediation: "Remove the key, rotate it, and load it from a secret manager or environment injection.",
        cwe: "CWE-798",
        pattern: /-----BEGIN (?:[A-Z0-9 ]* )?PRIVATE KEY(?: BLOCK)?-----/,
        secret: true,
    },
    {
        id: "secret-aws-access-key",
        category: "secrets",
        severity: "high",
        confidence: "high",
        title: "AWS access key ID",
        message: "A string with the shape of an AWS access key ID was found.",
        remediation: "Confirm whether it is live, rotate it, and move credentials out of the repository.",
        cwe: "CWE-798",
        pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/,
        secret: true,
    },
    {
        id: "secret-github-token",
        category: "secrets",
        severity: "high",
        confidence: "high",
        title: "GitHub token",
        message: "A GitHub personal access or fine-grained token was found.",
        remediation: "Revoke the token, issue a scoped replacement, and store it outside the repository.",
        cwe: "CWE-798",
        pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b/,
        secret: true,
    },
    {
        id: "secret-slack-token",
        category: "secrets",
        severity: "high",
        confidence: "high",
        title: "Slack token",
        message: "A Slack API token was found.",
        remediation: "Rotate the token in Slack and load it from a secret store.",
        cwe: "CWE-798",
        pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,
        secret: true,
    },
    {
        id: "secret-stripe-key",
        category: "secrets",
        severity: "high",
        confidence: "high",
        title: "Stripe secret key",
        message: "A Stripe secret or restricted key was found.",
        remediation: "Roll the key in the Stripe dashboard and keep it server-side in a secret store.",
        cwe: "CWE-798",
        pattern: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b/,
        secret: true,
    },
    {
        id: "secret-google-api-key",
        category: "secrets",
        severity: "medium",
        confidence: "high",
        title: "Google API key",
        message: "A Google API key was found.",
        remediation: "Restrict the key by API and origin, or rotate it and load it from configuration.",
        cwe: "CWE-798",
        pattern: /\bAIza[0-9A-Za-z_-]{35}\b/,
        secret: true,
    },
    {
        id: "secret-llm-api-key",
        category: "secrets",
        severity: "high",
        confidence: "high",
        title: "LLM provider API key",
        message: "An Anthropic- or OpenAI-shaped API key was found.",
        remediation: "Rotate the key with the provider and move it into a secret manager.",
        cwe: "CWE-798",
        pattern: /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})\b/,
        secret: true,
    },
    {
        id: "secret-jwt",
        category: "secrets",
        severity: "medium",
        confidence: "medium",
        title: "JSON Web Token",
        message: "A JWT literal was found; it may be a test fixture or a live credential.",
        remediation: "Check whether the token is live, avoid committing real tokens, and prefer short-lived test tokens.",
        cwe: "CWE-798",
        pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
        secret: true,
    },
    {
        id: "secret-assignment",
        category: "secrets",
        severity: "high",
        confidence: "medium",
        title: "Hardcoded credential assignment",
        message: "A password, secret, token or API key is assigned a literal value.",
        remediation: "Read the value from environment or a secret store; rotate it if it was ever committed.",
        cwe: "CWE-798",
        pattern: /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*['"][^'"\s]{8,}['"]/i,
        ignore: /(?:example|sample|placeholder|change[-_ ]?me|your[-_ ]|dummy|fake|test[-_ ]?(?:pass|key|secret)|xxx+|redacted|<[^>]+>|\$\{|process\.env|os\.environ|getenv|env\(|config\.|settings\.|undefined|null|true|false)/i,
        secret: true,
    },
    // ---- Injection and unsafe code ----------------------------------------
    {
        id: "js-eval",
        category: "injection",
        severity: "medium",
        confidence: "medium",
        title: "Dynamic code evaluation",
        message: "eval() or new Function() executes a string as code.",
        remediation: "Replace dynamic evaluation with explicit parsing or a constrained interpreter.",
        cwe: "CWE-95",
        owasp: "A03:2021",
        pattern: /\b(?:eval\s*\(|new\s+Function\s*\()/,
        files: /\.(?:[cm]?[jt]sx?)$/,
        ignore: /^\s*(?:\/\/|\*)/,
    },
    {
        id: "js-command-injection",
        category: "injection",
        severity: "high",
        confidence: "medium",
        title: "Possible command injection",
        message: "A child process is spawned through a shell with a non-literal argument.",
        remediation: "Use execFile/spawn with an argument array, or validate and escape every dynamic segment.",
        cwe: "CWE-78",
        owasp: "A03:2021",
        pattern: /\b(?:child_process\.)?(?:exec|execSync)\s*\([^)]*(?:\+|\$\{)/,
        files: /\.(?:[cm]?[jt]sx?)$/,
        ignore: /^\s*(?:\/\/|\*)/,
    },
    {
        id: "js-shell-true",
        category: "injection",
        severity: "medium",
        confidence: "medium",
        title: "Shell option enabled",
        message: "spawn() or execFile() is called with shell: true, which enables shell metacharacter injection.",
        remediation: "Avoid shell: true and pass arguments as an array.",
        cwe: "CWE-78",
        pattern: /\bshell\s*:\s*true\b/,
        files: /\.(?:[cm]?[jt]sx?)$/,
    },
    {
        id: "py-command-injection",
        category: "injection",
        severity: "high",
        confidence: "medium",
        title: "Possible command injection",
        message: "os.system(), shell=True, or a formatted string is passed to a process API.",
        remediation: "Use subprocess with a list of arguments and shell=False; never interpolate untrusted input.",
        cwe: "CWE-78",
        owasp: "A03:2021",
        pattern: /\b(?:os\.system\s*\(|subprocess\.(?:call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True)/,
        files: /\.py$/,
        ignore: /^\s*#/,
    },
    {
        id: "sql-string-interpolation",
        category: "injection",
        severity: "high",
        confidence: "medium",
        title: "SQL query built by string interpolation",
        message: "A SQL statement is assembled with concatenation or formatting instead of placeholders.",
        remediation: "Use parameterized queries or a query builder with bound parameters.",
        cwe: "CWE-89",
        owasp: "A03:2021",
        pattern: /(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WHERE)\b[^;\n]*(?:\+\s*(?:req\.|request\.|params|input|user)|\$\{[^}]+\}|%s|f['"][^'"]*\{[^}]+\})/i,
        files: /\.(?:[cm]?[jt]sx?|py|php|rb|java|go|cs)$/,
        ignore: /^\s*(?:\/\/|#|\*)/,
    },
    {
        id: "js-xss-sink",
        category: "xss",
        severity: "medium",
        confidence: "medium",
        title: "Unsafe HTML sink",
        message: "innerHTML, document.write() or dangerouslySetInnerHTML writes HTML that may contain untrusted input.",
        remediation: "Use textContent or a sanitizer (e.g. DOMPurify) before injecting HTML.",
        cwe: "CWE-79",
        owasp: "A03:2021",
        pattern: /(?:dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()/,
        files: /\.(?:[cm]?[jt]sx?|html?)$/,
        ignore: /^\s*(?:\/\/|\*)/,
    },
    {
        id: "insecure-tls",
        category: "crypto",
        severity: "medium",
        confidence: "high",
        title: "TLS certificate verification disabled",
        message: "Certificate verification is disabled for outbound connections.",
        remediation: "Enable verification and configure a trusted CA bundle instead.",
        cwe: "CWE-295",
        owasp: "A02:2021",
        pattern: /(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|\bcurl\s+[^\n]*-[a-zA-Z]*k\b)/,
        ignore: /^\s*(?:\/\/|#|\*)/,
    },
    {
        id: "py-unsafe-deserialization",
        category: "deserialization",
        severity: "high",
        confidence: "medium",
        title: "Unsafe deserialization",
        message: "pickle.loads() or yaml.load() without SafeLoader can execute code from untrusted data.",
        remediation: "Use json or yaml.safe_load(); never deserialize untrusted pickle data.",
        cwe: "CWE-502",
        owasp: "A08:2021",
        pattern: /\b(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)\n]*SafeLoader))/,
        files: /\.py$/,
        ignore: /^\s*#/,
    },
    {
        id: "java-deserialization",
        category: "deserialization",
        severity: "medium",
        confidence: "medium",
        title: "Unsafe deserialization primitive",
        message: "ObjectInputStream, Runtime.exec or unserialize() processes untrusted data unsafely.",
        remediation: "Use allow-listed deserialization filters or safe formats such as JSON.",
        cwe: "CWE-502",
        pattern: /\b(?:ObjectInputStream|Runtime\.getRuntime\(\)\.exec\s*\(|unserialize\s*\()/,
        files: /\.(?:java|php)$/,
        ignore: /^\s*(?:\/\/|#|\*)/,
    },
    {
        id: "weak-hash",
        category: "crypto",
        severity: "low",
        confidence: "medium",
        title: "Weak hash algorithm",
        message: "MD5 or SHA-1 is used; avoid it for integrity, signatures and passwords.",
        remediation: "Use SHA-256+ for integrity, a password KDF (argon2/bcrypt/scrypt) for passwords.",
        cwe: "CWE-327",
        owasp: "A02:2021",
        pattern: /(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)|crypto\.createHash|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["'])/i,
        ignore: /^\s*(?:\/\/|#|\*)/,
    },
    {
        id: "flask-debug",
        category: "misconfiguration",
        severity: "low",
        confidence: "medium",
        title: "Debug mode enabled",
        message: "Debug mode can expose an interactive debugger and stack traces in production.",
        remediation: "Disable debug mode in deployed environments and control it with an environment variable.",
        cwe: "CWE-489",
        pattern: /\b(?:app\.run\s*\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True)/,
        files: /\.py$/,
    },
    // ---- Infrastructure as code -------------------------------------------
    {
        id: "docker-user-root",
        category: "containers",
        severity: "low",
        confidence: "high",
        title: "Container runs as root",
        message: "The Dockerfile sets USER root or never drops privileges.",
        remediation: "Create a non-root user and add a USER instruction before the entrypoint.",
        cwe: "CWE-250",
        pattern: /^\s*USER\s+(?:root|0)\s*$/i,
        files: /(?:^|\/)Dockerfile(?:\.[^/]+)?$/i,
    },
    {
        id: "docker-latest-tag",
        category: "containers",
        severity: "low",
        confidence: "medium",
        title: "Unpinned base image",
        message: "FROM uses :latest or no tag, so builds are not reproducible.",
        remediation: "Pin the base image by version and ideally digest.",
        cwe: "CWE-1357",
        pattern: /^\s*FROM\s+[^\s:@]+(?::latest)?(?:\s+AS\s+\S+)?\s*$/i,
        files: /(?:^|\/)Dockerfile(?:\.[^/]+)?$/i,
    },
    {
        id: "k8s-privileged",
        category: "containers",
        severity: "high",
        confidence: "high",
        title: "Privileged container",
        message: "privileged: true grants full host device and capability access.",
        remediation: "Set privileged: false and grant only the required Linux capabilities.",
        cwe: "CWE-250",
        pattern: /^\s*privileged\s*:\s*true\s*$/i,
        files: /\.(?:ya?ml)$/i,
    },
    {
        id: "k8s-host-namespace",
        category: "containers",
        severity: "medium",
        confidence: "high",
        title: "Host namespace shared",
        message: "hostNetwork, hostPID or hostIPC exposes host resources to the pod.",
        remediation: "Remove the host namespace flag unless strictly required.",
        cwe: "CWE-250",
        pattern: /^\s*host(?:Network|PID|IPC)\s*:\s*true\s*$/i,
        files: /\.(?:ya?ml)$/i,
    },
    {
        id: "k8s-privilege-escalation",
        category: "containers",
        severity: "medium",
        confidence: "high",
        title: "Privilege escalation allowed",
        message: "allowPrivilegeEscalation: true lets a process gain more privileges than its parent.",
        remediation: "Set allowPrivilegeEscalation: false and drop ALL capabilities.",
        cwe: "CWE-250",
        pattern: /^\s*allowPrivilegeEscalation\s*:\s*true\s*$/i,
        files: /\.(?:ya?ml)$/i,
    },
    {
        id: "docker-socket-mount",
        category: "containers",
        severity: "high",
        confidence: "high",
        title: "Docker socket mounted",
        message: "Mounting /var/run/docker.sock gives the container root-equivalent control of the host.",
        remediation: "Avoid mounting the Docker socket; use a restricted proxy or rootless alternative.",
        cwe: "CWE-250",
        pattern: /\/var\/run\/docker\.sock/,
        files: /\.(?:ya?ml)$/i,
    },
    {
        id: "terraform-open-ingress",
        category: "cloud",
        severity: "high",
        confidence: "medium",
        title: "Ingress open to the internet",
        message: "A security group or firewall rule allows 0.0.0.0/0.",
        remediation: "Restrict the CIDR range to known networks; place public services behind a load balancer/WAF.",
        cwe: "CWE-284",
        pattern: /0\.0\.0\.0\/0/,
        files: /\.(?:tf|tfvars)$/i,
        ignore: /^\s*(?:#|\/\/)/,
    },
    {
        id: "terraform-public-storage",
        category: "cloud",
        severity: "high",
        confidence: "high",
        title: "Public storage or database",
        message: "A storage bucket or database is configured as public or publicly accessible.",
        remediation: "Disable public access and use signed URLs or private networking.",
        cwe: "CWE-284",
        pattern: /(?:acl\s*=\s*"public-read"|publicly_accessible\s*=\s*true)/i,
        files: /\.(?:tf|tfvars)$/i,
    },
    {
        id: "gha-pull-request-target",
        category: "ci",
        severity: "high",
        confidence: "medium",
        title: "pull_request_target workflow",
        message: "pull_request_target runs with repository secrets and a write token on fork PRs.",
        remediation: "Use pull_request, or avoid checking out and executing PR code with secrets in scope.",
        cwe: "CWE-829",
        pattern: /^\s*pull_request_target\s*:/,
        files: /\.(?:ya?ml)$/i,
    },
    {
        id: "gha-write-all",
        category: "ci",
        severity: "medium",
        confidence: "high",
        title: "Workflow has write-all permissions",
        message: "GITHUB_TOKEN is granted write access to every scope.",
        remediation: "Declare minimal per-job permissions (contents: read, etc.).",
        cwe: "CWE-250",
        pattern: /^\s*permissions\s*:\s*write-all\s*$/,
        files: /\.(?:ya?ml)$/i,
    },
];
const BINARY_EXTENSIONS = new Set([
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".pdf",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".tar",
    ".mp3",
    ".mp4",
    ".mov",
    ".avi",
    ".wav",
    ".ogg",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".bin",
    ".class",
    ".jar",
    ".wasm",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".pyc",
    ".o",
    ".a",
]);
const SKIP_FILES = new Set([
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "Cargo.lock",
    "poetry.lock",
    "Pipfile.lock",
    "composer.lock",
    "go.sum",
]);
const MANIFESTS = {
    "package.json": { ecosystem: "npm", audit: "npm audit --omit=dev (or osv-scanner --lockfile package-lock.json)" },
    "requirements.txt": { ecosystem: "pip", audit: "pip-audit -r requirements.txt (or osv-scanner)" },
    "pyproject.toml": { ecosystem: "python", audit: "pip-audit (or osv-scanner)" },
    "Pipfile": { ecosystem: "pipenv", audit: "pipenv check (or osv-scanner)" },
    "go.mod": { ecosystem: "go", audit: "govulncheck ./..." },
    "Cargo.toml": { ecosystem: "cargo", audit: "cargo audit" },
    "Gemfile": { ecosystem: "ruby", audit: "bundle audit check --update" },
    "composer.json": { ecosystem: "composer", audit: "composer audit" },
    "pom.xml": { ecosystem: "maven", audit: "mvn org.owasp:dependency-check-maven:check" },
    "build.gradle": { ecosystem: "gradle", audit: "gradle dependencyCheckAnalyze" },
    "build.gradle.kts": { ecosystem: "gradle", audit: "gradle dependencyCheckAnalyze" },
};
const SAFE_ENV_NAMES = new Set([".env.example", ".env.sample", ".env.template", ".env.dist"]);
function isSkippedDir(name, skipDirs) {
    return skipDirs.has(name) || name === ".git";
}
function shouldScanFile(name) {
    if (SKIP_FILES.has(name))
        return false;
    const ext = path.extname(name).toLowerCase();
    if (BINARY_EXTENSIONS.has(ext))
        return false;
    if (name.endsWith(".min.js") || name.endsWith(".map"))
        return false;
    return true;
}
function ruleApplies(rule, relative) {
    if (!rule.files)
        return true;
    return rule.files.test(relative);
}
function severityRank(severity) {
    return { critical: 0, high: 1, medium: 2, low: 3, info: 4 }[severity];
}
export function sortFindings(findings) {
    return [...findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.file.localeCompare(b.file) || a.line - b.line);
}
export function summarizeFindings(findings) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const finding of findings)
        counts[finding.severity] += 1;
    return counts;
}
function parseEnvKeys(content) {
    let count = 0;
    for (const line of content.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#"))
            continue;
        if (/^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S+/.test(trimmed))
            count += 1;
    }
    return count;
}
async function scanFile(absolute, relative, content, add) {
    const lines = content.split(/\r?\n/);
    for (const rule of RULES) {
        if (!ruleApplies(rule, relative))
            continue;
        let perFile = 0;
        const limit = rule.maxPerFile ?? 15;
        for (let index = 0; index < lines.length; index += 1) {
            const line = lines[index];
            if (line.length > 10_000)
                continue;
            if (rule.ignore && rule.ignore.test(line))
                continue;
            if (!rule.pattern.test(line))
                continue;
            const evidenceRaw = rule.secret ? redactSecrets(line).text : line;
            add({
                rule: rule.id,
                category: rule.category,
                severity: rule.severity,
                confidence: rule.confidence,
                title: rule.title,
                message: rule.message,
                remediation: rule.remediation,
                file: relative,
                line: index + 1,
                evidence: trimEvidence(redactSecrets(evidenceRaw).text),
                ...(rule.cwe ? { cwe: rule.cwe } : {}),
                ...(rule.owasp ? { owasp: rule.owasp } : {}),
            });
            perFile += 1;
            if (perFile >= limit)
                break;
        }
    }
}
export async function scanWorkspace(rootInput, options = {}) {
    const started = Date.now();
    const root = path.resolve(rootInput);
    const maxFileBytes = options.maxFileBytes ?? 1_000_000;
    const maxFiles = options.maxFiles ?? 5_000;
    const maxFindings = options.maxFindings ?? 500;
    const skipDirs = new Set(options.skipDirs ?? []);
    const findings = [];
    const manifests = [];
    const external = [];
    let scannedFiles = 0;
    let skippedFiles = 0;
    let truncated = false;
    const add = (finding) => {
        if (findings.length >= maxFindings) {
            truncated = true;
            return;
        }
        findings.push(finding);
    };
    const queue = [root];
    while (queue.length > 0) {
        if (options.signal?.aborted)
            break;
        const dir = queue.shift();
        let entries;
        try {
            entries = await fs.readdir(dir, { withFileTypes: true });
        }
        catch {
            continue;
        }
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
            if (options.signal?.aborted)
                break;
            if (entry.isSymbolicLink())
                continue;
            const absolute = path.join(dir, entry.name);
            if (entry.isDirectory()) {
                if (!isSkippedDir(entry.name, skipDirs))
                    queue.push(absolute);
                continue;
            }
            if (!entry.isFile())
                continue;
            if (scannedFiles >= maxFiles) {
                truncated = true;
                break;
            }
            const relative = path.relative(root, absolute).split(path.sep).join("/");
            if (!shouldScanFile(entry.name)) {
                skippedFiles += 1;
                continue;
            }
            let size = 0;
            try {
                const stat = await fs.stat(absolute);
                size = stat.size;
            }
            catch {
                continue;
            }
            if (size > maxFileBytes) {
                skippedFiles += 1;
                continue;
            }
            let buffer;
            try {
                buffer = await fs.readFile(absolute);
            }
            catch {
                skippedFiles += 1;
                continue;
            }
            if (buffer.subarray(0, Math.min(1024, buffer.length)).includes(0)) {
                skippedFiles += 1;
                continue;
            }
            const content = buffer.toString("utf8");
            scannedFiles += 1;
            const manifest = MANIFESTS[entry.name];
            if (manifest) {
                manifests.push({ file: relative, ecosystem: manifest.ecosystem, audit: manifest.audit });
            }
            if ((entry.name === ".env" || entry.name.startsWith(".env.")) && !SAFE_ENV_NAMES.has(entry.name)) {
                const keys = parseEnvKeys(content);
                if (keys > 0) {
                    add({
                        rule: "env-file-committed",
                        category: "secrets",
                        severity: "medium",
                        confidence: "medium",
                        title: "Environment file with values in workspace",
                        message: `A ${entry.name} file contains ${keys} key/value pair(s). Confirm it is not committed to git.`,
                        remediation: "Add .env files to .gitignore, commit only an .env.example, and rotate any committed values.",
                        cwe: "CWE-538",
                        file: relative,
                        line: 1,
                        evidence: `${entry.name}: ${keys} KEY=VALUE entries (values redacted)`,
                    });
                }
            }
            await scanFile(absolute, relative, content, add);
        }
    }
    if (options.runExternal !== false && options.external && options.external.length > 0) {
        for (const command of options.external) {
            if (options.signal?.aborted)
                break;
            try {
                const result = await execAsync(command, {
                    cwd: root,
                    timeout: 60_000,
                    maxBuffer: 5 * 1024 * 1024,
                    env: { ...process.env, NO_COLOR: "1" },
                });
                external.push({
                    command,
                    ok: true,
                    output: `${result.stdout ?? ""}${result.stderr ? `\n${result.stderr}` : ""}`.slice(0, 8_000),
                });
            }
            catch (error) {
                const failure = error;
                const output = `${failure.stdout ?? ""}${failure.stderr ? `\n${failure.stderr}` : ""}${failure.stdout || failure.stderr ? "" : failure.message ?? String(error)}`;
                external.push({ command, ok: false, output: output.slice(0, 8_000) });
            }
        }
    }
    return {
        root,
        scannedFiles,
        skippedFiles,
        truncated,
        findings: sortFindings(findings),
        manifests,
        external,
        durationMs: Date.now() - started,
    };
}
export function formatMarkdown(result, title = "Security scan") {
    const counts = summarizeFindings(result.findings);
    const lines = [];
    lines.push(`# ${title}`);
    lines.push("");
    lines.push(`- Root: \`${result.root}\``);
    lines.push(`- Files scanned: ${result.scannedFiles} (skipped ${result.skippedFiles})`);
    lines.push(`- Findings: ${result.findings.length} — critical ${counts.critical}, high ${counts.high}, medium ${counts.medium}, low ${counts.low}, info ${counts.info}`);
    lines.push(`- Duration: ${result.durationMs} ms${result.truncated ? " (results truncated)" : ""}`);
    lines.push("");
    if (result.findings.length > 0) {
        lines.push("| Severity | Rule | Location | Finding | Evidence |");
        lines.push("| --- | --- | --- | --- | --- |");
        for (const finding of result.findings) {
            const location = `${finding.file}:${finding.line}`;
            const evidence = finding.evidence.replace(/\|/g, "\\|").replace(/`/g, "'");
            lines.push(`| ${finding.severity} | \`${finding.rule}\` | \`${location}\` | ${finding.title}${finding.cwe ? ` (${finding.cwe})` : ""} | \`${evidence}\` |`);
        }
        lines.push("");
        const rules = new Map();
        for (const finding of result.findings)
            if (!rules.has(finding.rule))
                rules.set(finding.rule, finding);
        lines.push("## Remediation");
        for (const [rule, finding] of rules) {
            lines.push(`- **${rule}**: ${finding.remediation}`);
        }
        lines.push("");
    }
    else {
        lines.push("No rule-based findings. This is a heuristic scan, not a proof of security.");
        lines.push("");
    }
    if (result.manifests.length > 0) {
        lines.push("## Dependency manifests");
        for (const manifest of result.manifests) {
            lines.push(`- \`${manifest.file}\` (${manifest.ecosystem}) — run: \`${manifest.audit}\``);
        }
        lines.push("");
    }
    if (result.external.length > 0) {
        lines.push("## External scanners");
        for (const item of result.external) {
            lines.push(`### \`${item.command}\` (${item.ok ? "exit 0" : "non-zero"})`);
            lines.push("```");
            lines.push(item.output.trim() || "(no output)");
            lines.push("```");
        }
        lines.push("");
    }
    return lines.join("\n");
}
export function formatJson(result) {
    return JSON.stringify(result, null, 2);
}
const SARIF_LEVEL = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note",
    info: "note",
};
export function formatSarif(result) {
    const rules = new Map();
    for (const finding of result.findings)
        if (!rules.has(finding.rule))
            rules.set(finding.rule, finding);
    const sarif = {
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [
            {
                tool: {
                    driver: {
                        name: "opencode-security",
                        informationUri: "https://github.com/z13z4ck/opencode-security",
                        rules: [...rules.values()].map((finding) => ({
                            id: finding.rule,
                            name: finding.title,
                            shortDescription: { text: finding.title },
                            fullDescription: { text: finding.message },
                            help: { text: finding.remediation },
                            properties: {
                                tags: [finding.category, ...(finding.cwe ? [finding.cwe] : [])],
                                securitySeverity: finding.severity,
                                confidence: finding.confidence,
                            },
                        })),
                    },
                },
                results: result.findings.map((finding) => ({
                    ruleId: finding.rule,
                    level: SARIF_LEVEL[finding.severity],
                    message: { text: `${finding.title}: ${finding.message}` },
                    locations: [
                        {
                            physicalLocation: {
                                artifactLocation: { uri: finding.file },
                                region: { startLine: finding.line, snippet: { text: finding.evidence } },
                            },
                        },
                    ],
                    properties: {
                        severity: finding.severity,
                        confidence: finding.confidence,
                        ...(finding.cwe ? { cwe: [finding.cwe] } : {}),
                        ...(finding.owasp ? { owasp: [finding.owasp] } : {}),
                    },
                })),
            },
        ],
    };
    return JSON.stringify(sarif, null, 2);
}
