const RULES = [
    {
        name: "private-key",
        pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g,
        replacement: "[REDACTED PRIVATE KEY]",
    },
    {
        name: "aws-access-key",
        pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g,
        replacement: "[REDACTED AWS KEY]",
    },
    {
        name: "github-token",
        pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
        replacement: "[REDACTED GITHUB TOKEN]",
    },
    {
        name: "slack-token",
        pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
        replacement: "[REDACTED SLACK TOKEN]",
    },
    {
        name: "stripe-key",
        pattern: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
        replacement: "[REDACTED STRIPE KEY]",
    },
    {
        name: "google-api-key",
        pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
        replacement: "[REDACTED GOOGLE KEY]",
    },
    {
        name: "anthropic-key",
        pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
        replacement: "[REDACTED ANTHROPIC KEY]",
    },
    {
        name: "openai-key",
        pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
        replacement: "[REDACTED API KEY]",
    },
    {
        name: "jwt",
        pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
        replacement: "[REDACTED JWT]",
    },
    {
        name: "bearer",
        pattern: /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}/g,
        replacement: "$1 [REDACTED]",
    },
    {
        name: "credential-assignment",
        pattern: /(\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*['"]?)([^'"\s,;]{8,})/gi,
        replacement: "$1[REDACTED]",
    },
    {
        name: "url-credentials",
        pattern: /(\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)([^@\s]{3,})(@)/gi,
        replacement: "$1[REDACTED]$3",
    },
];
/** Redact common secret shapes from text before it leaves the local session. */
export function redactSecrets(text) {
    let output = text;
    let count = 0;
    for (const rule of RULES) {
        rule.pattern.lastIndex = 0;
        output = output.replace(rule.pattern, (...args) => {
            count += 1;
            const match = args[0];
            if (rule.replacement.includes("$")) {
                return match.replace(rule.pattern, rule.replacement);
            }
            return rule.replacement;
        });
    }
    return { text: output, count };
}
/** Truncate long text on a line boundary, keeping the head and tail. */
export function clampText(text, maxChars) {
    if (text.length <= maxChars)
        return { text, truncated: false };
    const head = Math.floor(maxChars * 0.6);
    const tail = Math.max(20, maxChars - head - 40);
    const marker = `\n...[truncated ${Math.max(0, text.length - head - tail)} chars]...\n`;
    return {
        text: text.slice(0, head) + marker + text.slice(text.length - tail),
        truncated: true,
    };
}
