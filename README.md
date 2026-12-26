<p align="center">
  <img src="assets/banner.svg" alt="opencode-security: security agents, fresh-context advisor, deterministic scanner, guardrails and optional REA reverse engineering for OpenCode" width="100%">
</p>

# opencode-security

A security workbench plugin for [OpenCode](https://opencode.ai) V2. It is not a read-only research assistant: it ships full-access security agents that can review code, model threats, run authorized active tests, write proof-of-concept exploits and regression tests, implement fixes and verify them — plus a configurable fresh-context advisor whose model is chosen by you (local open-source LLMs, OpenRouter, Anthropic, or a different model per task kind).

It also adds a deterministic scanner, guardrails for dangerous shell commands and sensitive file reads, five security skills, ten slash commands, and an optional REA-backed reverse-engineering specialist.

> Status: early `0.2.1`. The plugin API targets OpenCode `2.6.x`.

## Install

The `dist/` build output is committed so GitHub installs do not need to run a
build step:

```sh
opencode plugin add github:z13z4ck/opencode-security
```

If your OpenCode build rejects the git package (for example, with a `git dep
preparation failed` error), use a local checkout instead. Clone the repository,
run `npm install && npm run compile`, and point OpenCode at the checkout in
`~/.config/opencode/opencode.jsonc` or project `.opencode/opencode.jsonc`
(run `npm run compile` again after changing files under `src/`):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "/absolute/path/to/opencode-security",
      "options": {
        // see Configuration below
      },
    },
  ],
}
```

An empty `options` object gives the defaults: the advisor subagent inherits the session model, the guard asks before destructive commands and sensitive reads, and the scanner is local-only.

## What you get

### Agents

| Agent ID | Mode | Access | Role |
| --- | --- | --- | --- |
| `security` | primary | full tools (shell, edit, network) | Security engineer. Plans and executes end-to-end security work: attack surface mapping, code/config review, active testing within scope, exploit validation, fixing and verification. |
| `security-advisor` | subagent | read-only by default (`advisor.role: "full"` grants edit/shell) | Fresh-context second opinion on the configured advisor model. Returns a structured VERDICT / CONFIDENCE / BLOCKERS / RISKS / NEXT STEPS card. |
| `security-reviewer` | subagent | read-only | Reviews diffs, branches, files and repositories for security defects with file:line evidence, CWE/OWASP mapping and minimal fixes. |
| `security-threat-modeler` | subagent | read-only | Assets, actors, trust boundaries, data flows, STRIDE/LINDDUN threats, abuse cases and prioritized mitigations. |
| `security-pentester` | subagent | full tools | Authorized active testing: recon, web/API/network testing, safe exploitation, PoC scripts, evidence and cleanup. Scope discipline is built into the prompt. |
| `security-fixer` | subagent | full tools | Applies minimal root-cause fixes with regression tests that fail before and pass after, then re-runs the scanner. |
| `security-reverse-engineer` | subagent | read-only + REA tools | Uses REA to inspect authorized binaries, applications, archives, Android, .NET, firmware and runtime recordings with retained Evidence and explicit coverage limits. |

Only the reviewer, threat modeler and (by default) advisor are read-only. The security engineer, pentester and fixer can actively test, write PoCs and change code. The reverse engineer uses REA observations rather than editing project files.

### Tools

| Tool | Purpose |
| --- | --- |
| `security_advisor` | Consult the configured advisor model with fresh context. Parameters: `question`, optional `kind` (`general`, `review`, `threat_model`, `exploit`, `triage`, `fix`), optional `context`. Secrets are redacted when `advisor.redactSecrets` is true. Tries the configured model chain in order and reports every failed attempt. |
| `security_scan` | Deterministic local scan for secrets, injection/unsafe-code patterns, TLS/deserialization/crypto mistakes, Docker/Kubernetes/Terraform/GitHub Actions misconfigurations and dependency manifests. Optional configured external scanner commands. Parameters: `path`, `max_findings`, `run_external`. |
| `security_report` | Builds a report from the latest scan or a fresh one in `markdown`, `json` or SARIF 2.1.0; optionally writes it to a file inside the workspace (`output`). |
| `security_status` | Shows agents, advisor model routing, guard mode, scanner limits, last scan counters and advisor consult counters. |
| `security_rea_status` | Checks REA MCP registration, CLI availability and Node compatibility without downloading anything. |
| `security_rea_setup` | Installs/registers the pinned REA backend for OpenCode after a permission prompt. Reuses healthy registrations and can re-enable disabled ones. |

### Commands

`/security`, `/security-review`, `/security-threat-model`, `/security-pentest`, `/security-re`, `/security-scan`, `/security-fix`, `/security-advisor`, `/security-report`, `/security-status`.

Arguments follow the command, e.g. `/security-review src/auth/` or `/security-advisor Is this JWT validation bypassable?`.

### Skills

- `security-review-methodology` — attack surface, data flow, authz matrix, class checklist, validation, reporting.
- `threat-modeling` — STRIDE/LINDDUN, abuse cases, prioritization, mitigations.
- `pentest-playbook` — authorization, recon, test matrix, safe exploitation, evidence, cleanup.
- `security-fix-verification` — root cause, regression test first, minimal patch, re-scan.
- `reverse-engineering` — REA Evidence, static-first inspection, runtime authorization, coverage limits and isolated observations.

### Guardrails

- **Dangerous shell commands** are escalated to `ask` (or `deny` with `guard.mode: "deny"`): recursive deletes of root/home/current/wildcards, disk formatting, raw device writes, fork bombs, `curl | sh`, force-push, hard reset, destructive SQL, `terraform destroy`, `kubectl delete`, Docker prune, shutdown/reboot, package publish, plus your own regex patterns. Ordinary commands like `rm -rf node_modules` or `git status` pass.
- **Sensitive file reads** (`.env*`, SSH keys, `*.pem`, `*.key`, `.aws/credentials`, `.npmrc`, `secrets.*`, service account JSON, etc.) are escalated to `ask`; templates such as `.env.example` pass.
- **Policy injection**: every model request and compaction for a security agent gets a short policy block showing advisor routing, guard mode and scanner/report tools.

The guard is an accident guard, not a sandbox: it inspects the resource strings OpenCode reports to the permission hook. It cannot stop everything a determined or compromised model could do.

## Configuration

All options are optional. Put them under the plugin's `options` object.

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "opencode-security",
      "options": {
        "advisor": {
          "enabled": true,
          "mode": "advisory",
          "role": "read-only",
          "model": "ollama/qwen3-coder",
          "models": {
            "general": "ollama/qwen3-coder",
            "review": "lmstudio/qwen2.5-coder-32b#high",
            "threat_model": "openrouter/deepseek/deepseek-r1",
            "exploit": "openrouter/anthropic/claude-sonnet-5-5",
            "triage": "ollama/qwen3-coder",
            "fix": "lmstudio/qwen2.5-coder-32b",
            "reverse_engineer": "openrouter/anthropic/claude-sonnet-5-5"
          },
          "fallbacks": ["openrouter/deepseek/deepseek-chat", "ollama/llama3.3"],
          "redactSecrets": true,
          "maxContextChars": 48000
        },
        "models": {
          "security": "anthropic/claude-sonnet-5-5",
          "advisor": "ollama/qwen3-coder",
          "reviewer": "ollama/qwen3-coder#high",
          "pentester": "openrouter/anthropic/claude-sonnet-5-5",
          "fixer": "anthropic/claude-sonnet-5-5",
          "threat_modeler": "openrouter/deepseek/deepseek-r1",
          "reverse_engineer": "openrouter/anthropic/claude-sonnet-5-5"
        },
        "guard": {
          "enabled": true,
          "mode": "ask",
          "sensitiveReads": true,
          "extraPatterns": ["kubectl apply", "deploy\\s+--prod"]
        },
        "scanner": {
          "maxFiles": 5000,
          "maxFileBytes": 1000000,
          "maxFindings": 500,
          "external": ["semgrep --json --quiet .", "gitleaks detect --no-banner --redact"]
        },
        "policy": { "inject": true },
        "rea": {
          "enabled": true,
          "version": "7.2.0"
        }
      },
    },
  ],
}
```

### Model references

Models use OpenCode's `provider/model` format with an optional `#variant`, e.g. `ollama/qwen3-coder`, `lmstudio/qwen2.5-coder-32b#high`, `openrouter/deepseek/deepseek-r1`. The expanded object form is also accepted: `{ "providerID": "ollama", "id": "qwen3-coder", "variant": "high" }`.

The provider must be configured in OpenCode (provider config, `opencode auth`, or environment). This plugin does not bundle providers or credentials.

### Configurable advisor — per-task routing

Different security tasks need different models. The advisor tool chooses a model chain for the requested `kind`:

1. `advisor.models.<kind>` (for `general`, `review`, `threat_model`, `exploit`, `triage`, `fix`, `reverse_engineer`)
2. `advisor.models.general` (when a more specific kind is not set)
3. `advisor.model`
4. each entry in `advisor.fallbacks` in order
5. if none are configured, OpenCode's default model for a `session.generate` request

Each candidate is tried until one succeeds; if every candidate fails, the tool returns the attempted models and errors so you can fix provider access or model IDs. Duplicate entries are removed while keeping order.

For the `security-advisor` subagent, the model is `models.advisor`, else `advisor.models.general`, else `advisor.model`; if none are set it inherits the session model. Other agents use `models.<agent>` when set, otherwise the session model.

Why per-kind routing helps with open-source models: a small local coder model may be fine for `triage` and `review`, while `exploit` or a final design call can route to a stronger remote model (or a larger local reasoning model), and `fallbacks` degrade gracefully when a local server is down.

### Advisor modes and role

- `advisor.mode: "advisory"` (default): the advisor is available and the security agent is told to use it as a second opinion.
- `advisor.mode: "required"`: the policy injected into security agents says the advisor is required for high-impact findings and fixes. (This is a strong instruction, not a hard harness gate.)
- `advisor.mode: "off"` (or `advisor.enabled: false`): the `security_advisor` tool and `/security-advisor` command are not registered, and the advisor agent is hidden.
- `advisor.role: "read-only"` (default) keeps the advisor subagent unable to edit or run shell commands. Set `"full"` if you want the advisor to also be able to test or patch.

### Optional REA reverse engineering

`security-reverse-engineer` and `/security-re` use [REA](https://github.com/morluto/rea) for native binaries, JavaScript/Electron applications, Android, .NET, JVM, firmware, archives, websites and recorded runtime/network activity. REA supplies retained Evidence, pagination, comparisons and optional Ghidra/Hopper/IDA/Kuna/Frida providers; this plugin keeps scope, orchestration, finding verification and reporting.

REA is lazy and optional. Loading this plugin does not download it. `security_rea_status` checks the existing MCP registration, CLI and Node compatibility. If setup is needed, `security_rea_setup` requests permission and runs REA's official OpenCode setup with the pinned `rea-agents@7.2.0` package. Existing healthy registrations are reused, disabled registrations can be re-enabled, and optional analysis providers are never installed automatically.

REA requires Node `22.23.4+`, `24.22.1+`, or `26.12.1+` (Node 23 and 25 are unsupported). Set `rea.enabled: false` to hide the specialist and its tools/commands. Set `rea.version` to an exact newer package version when upgrading. Runtime capture, debugging and Frida still require explicit target authorization.

### Scanner options

- `scanner.maxFiles`, `maxFileBytes`, `maxFindings` bound scan work.
- `scanner.skipDirs` is additive to the built-in skip list (`node_modules`, `.git`, `dist`, `build`, `vendor`, `.venv`, `venv`, `__pycache__`, `.next`, `.nuxt`, `target`, `coverage`, `.opencode`, `.cache`).
- `scanner.external` is a list of shell commands run in the workspace when `security_scan` runs (unless `run_external: false`) and on fresh report scans. They are executed with your user's permissions — only configure commands you trust. Output is truncated and included in the scan result.

### Guard options

- `guard.enabled` / `guard.mode`: `"ask"` (default), `"deny"`, or `"off"`.
- `guard.sensitiveReads`: escalate reads of credential-like files to `ask` (default `true`).
- `guard.extraPatterns`: extra regular expressions matched against shell commands; invalid patterns are ignored.

## How it works

```
src/
  index.ts      plugin setup: agents, skills, commands, tools, hooks
  config.ts     option normalization and defaults
  models.ts     model parsing and advisor fallback chains
  prompts.ts    agent prompts, skills, commands, policy card
  scanner.ts    file walker, rules, manifests, external commands, formatters
  redact.ts     secret redaction and context clamping
  rea.ts        optional REA readiness detection and permission-gated setup
  guard.ts      dangerous command and sensitive path detection
  tests/        unit and plugin integration tests
```

- Agents and skills are registered through OpenCode's `agent.transform` / `skill.transform`, so they exist without copying files into your project.
- `security_scan` and `security_report` can run in Code Mode (`codemode: true`).
- The latest scan and counters are stored in the plugin's OpenCode storage (`stat`, `scan/latest`).
- The context and compaction hooks only add the policy block for agents whose ID starts with `security`.

## Limitations and safety

- The scanner is heuristic: regex-based secrets, risky code shapes, IaC misconfigurations and dependency manifests. It is a fast baseline, not a proof of security and not a replacement for dedicated SAST/DAST/dependency tools. Add your preferred tools through `scanner.external`.
- Findings can be false positives or missed issues. Agents are instructed to validate manually; you should still review all findings and fixes.
- Secret redaction is best-effort pattern matching. Never put credentials in prompts or reports; prefer local models for sensitive code when remote providers are used.
- External scanner commands run arbitrary local commands from your config. Treat config as code.
- Model availability, quality and safety depend on the configured provider. When using remote providers, code/context sent to the advisor leaves your machine (after redaction).
- Active testing requires authorization. The pentester prompt enforces scope discipline, but you remain responsible for what is in scope.

## Development

```sh
npm install
npm test          # compiles and runs unit + plugin integration tests
npm run typecheck
npm run compile
```

To try a local checkout in OpenCode, point a project `opencode.jsonc` at the folder with `"plugins": ["/absolute/path/to/opencode-security"]` and run `opencode debug agents` to see the security agents registered.

## License

MIT © Aziz (z13z4ck)
