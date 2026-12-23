const DANGEROUS_PATTERNS = [
    {
        rule: "rm-recursive-root",
        pattern: /\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\s+(?:--no-preserve-root\s+)?(?:\/|~|\$HOME|\$\{HOME\}|\.\.?)(?:\s|$)/i,
        reason: "recursive delete of a root, home or current directory",
    },
    {
        rule: "rm-recursive-glob",
        pattern: /\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\s+["']?(?:\*|\/\*|~\/\*|\.\/\*)["']?(?:\s|$)/i,
        reason: "recursive delete of a wildcard",
    },
    {
        rule: "disk-format",
        pattern: /\b(?:mkfs(?:\.[a-z0-9]+)?|wipefs|fdisk|parted|diskpart)\b/i,
        reason: "disk formatting or partitioning",
    },
    {
        rule: "dd-device",
        pattern: /\bdd\b[^\n]*\bof=\/dev\/(?!null\b|zero\b|stdout\b)/i,
        reason: "raw write to a device",
    },
    {
        rule: "redirect-device",
        pattern: />\s*\/dev\/(?:sd|nvme|hd|disk|mmcblk)[a-z0-9]*/i,
        reason: "raw redirect to a block device",
    },
    {
        rule: "fork-bomb",
        pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/,
        reason: "shell fork bomb",
    },
    {
        rule: "pipe-to-shell",
        pattern: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|fi)?sh\b/i,
        reason: "downloaded script piped directly into a shell",
    },
    {
        rule: "chmod-world-writable-root",
        pattern: /\bchmod\s+(?:-[a-zA-Z]*R[a-zA-Z]*\s+)?(?:0?777|a\+rwx)\s+(?:\/|~|\$HOME)\s*$/i,
        reason: "world-writable permissions on a root or home path",
    },
    {
        rule: "git-force-push",
        pattern: /\bgit\s+push\b[^\n]*(?:--force(?:-with-lease)?|\s-f(?:\s|$))/i,
        reason: "force-pushing a git branch",
    },
    {
        rule: "git-reset-hard",
        pattern: /\bgit\s+reset\s+--hard\b/i,
        reason: "hard reset discards uncommitted work",
    },
    {
        rule: "git-clean-force",
        pattern: /\bgit\s+clean\s+(?:-[a-zA-Z]*f[a-zA-Z]*d|[a-zA-Z]*d[a-zA-Z]*f)/i,
        reason: "git clean removes untracked files",
    },
    {
        rule: "sql-destructive",
        pattern: /\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE\s+(?:TABLE\s+)?[a-z_"`]|DELETE\s+FROM\s+[a-z_"`]+\s*(?:;|$))/i,
        reason: "destructive SQL statement",
    },
    {
        rule: "terraform-destroy",
        pattern: /\bterraform\s+destroy\b/i,
        reason: "destroys infrastructure",
    },
    {
        rule: "kubectl-delete",
        pattern: /\bkubectl\s+delete\b/i,
        reason: "deletes cluster resources",
    },
    {
        rule: "docker-prune",
        pattern: /\bdocker\s+(?:system|volume|image|container|builder)\s+prune\b/i,
        reason: "prunes Docker data",
    },
    {
        rule: "system-power",
        pattern: /\b(?:shutdown|reboot|halt|poweroff)\b/i,
        reason: "powers off or reboots the machine",
    },
    {
        rule: "npm-publish",
        pattern: /\b(?:npm|pnpm|yarn)\s+publish\b/i,
        reason: "publishes a package",
    },
];
const SENSITIVE_BASENAMES = new Set([
    ".env",
    ".env.local",
    ".env.production",
    ".env.prod",
    ".env.staging",
    ".env.development",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "secrets.toml",
    ".htpasswd",
]);
const SENSITIVE_SUFFIXES = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"];
const SENSITIVE_PATHS = [/\.aws\/credentials$/i, /\.ssh\/id_[a-z0-9_]+$/i, /(?:^|\/)etc\/shadow$/i, /service[-_]?account[^/]*\.json$/i];
const SAFE_SUFFIXES = [".example", ".sample", ".template", ".dist", ".pub"];
export function detectDangerousCommand(command, extraPatterns = []) {
    const text = command.replace(/\s+/g, " ").trim();
    if (!text)
        return undefined;
    for (const item of DANGEROUS_PATTERNS) {
        if (item.pattern.test(text))
            return { rule: item.rule, reason: item.reason };
    }
    for (const raw of extraPatterns) {
        try {
            const pattern = new RegExp(raw, "i");
            if (pattern.test(text))
                return { rule: `custom:${raw}`, reason: "matches a configured guard pattern" };
        }
        catch {
            // Ignore invalid user-supplied patterns; they are reported by status instead.
        }
    }
    return undefined;
}
export function isSensitivePath(filePath) {
    const normalized = filePath.replace(/\\/g, "/").replace(/\/+$/g, "");
    const base = normalized.split("/").pop() ?? normalized;
    const lowerBase = base.toLowerCase();
    if (SAFE_SUFFIXES.some((suffix) => lowerBase.endsWith(suffix)))
        return false;
    if (lowerBase === ".env" || lowerBase.startsWith(".env."))
        return true;
    if (SENSITIVE_BASENAMES.has(lowerBase))
        return true;
    if (SENSITIVE_SUFFIXES.some((suffix) => lowerBase.endsWith(suffix)))
        return true;
    return SENSITIVE_PATHS.some((pattern) => pattern.test(normalized));
}
/** Redact a line for display as evidence, without leaking the matched value. */
export function trimEvidence(line, max = 180) {
    const cleaned = line.replace(/\s+/g, " ").trim();
    return cleaned.length > max ? `${cleaned.slice(0, max - 1)}…` : cleaned;
}
