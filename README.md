![JavaScript](https://img.shields.io/badge/JavaScript-ES_Modules-yellow) ![Tests](https://img.shields.io/badge/tests-14%2F14_passing-brightgreen) ![Dependencies](https://img.shields.io/badge/dependencies-0-blue) ![License](https://img.shields.io/badge/license-MIT-green)

# MCP CONFIG AUDIT

### Paste your MCP config. Get a security grade before an agent gets your keys.

*One risky sample config in this repo — a hardcoded GitHub token, filesystem access on `/`, a bash wrapper, a privileged Docker container and a plain-HTTP remote server — grades **F (0/100) with 5 critical findings**. The fixed version grades **A**. The audit runs entirely in your browser tab, because a file full of secrets should never be uploaded anywhere.*

## The Problem We're Solving

MCP (Model Context Protocol) became the default way AI agents reach real tools — and its config file became a vault nobody audits:

| Figure | What it means | Source |
|---|---|---|
| 97M+ | Monthly MCP SDK downloads | Anthropic ecosystem update, Dec 2025 |
| 50.8% | Developers with at least one MCP server installed | Snyk, Jun 2026 (~10,000 environments) |
| 24,008 | Unique secrets found in MCP config files on public GitHub in 2025 (2,117 valid) | GitGuardian, Mar 2026 |
| 86% | MCP servers running locally, with the developer's own permissions | Clutch Security, Dec 2025 |
| 492 | MCP servers exposed to the internet with no authentication or encryption | Trend Micro, Jul 2025 |
| 53% | Open-source MCP servers relying on static API keys / personal access tokens | Astrix, Oct 2025 |

The failure modes are mundane, which is why they work:

- A real token pasted into `env` because the README said so — then the config gets committed, synced or screenshotted.
- `npx -y some-server` with no version: every launch runs tomorrow's unreviewed release. The first confirmed malicious MCP server, postmark-mcp, shipped 15 clean versions before adding a hidden BCC in 1.0.16.
- A filesystem server scoped to `/` or `~`, so a prompt-injected agent can read everything you can.
- `autoApprove` on write/delete/execute tools — the human checkpoint, removed.
- Remote servers over plain HTTP, or bound to `0.0.0.0` with no auth.

Paid secret scanners (GitHub Secret Protection $19/active committer/month, Snyk from $25/month, GitGuardian quote-based past 25 devs — checked Dec 2026) scan your organisation's repos. None of them grade the config on your laptop, and uploading that file to a SaaS is exactly the wrong move. Checked 29 Dec 2026: GitHub search for `mcp security scanner mcp.json audit` returns **2 repositories** — one archived, both 0 stars. The demand is proven (agent-security toolkits are pulling hundreds of stars); a zero-install, private, paste-and-grade auditor is the missing shape.

## Why Browser-First, Not CLI-First

> The config you need to audit is the last file you should upload — and the last tool you should have to install and trust first.

CLI scanners ask you to install code to check whether your installed code is safe. MCP Config Audit is a static page plus one pure-JavaScript module with **zero dependencies and zero network calls**: paste, grade, copy the sanitized config. You can read every rule in `src/core.js` in one sitting, and the same module runs the tests and the CLI demo.

## Demo / Live Link

**https://mcp-config-audit.vercel.app**

The demo shows:

- A risky 5-server sample pre-loaded: grade **F**, 5 critical / 4 high / 1 medium findings, each with a concrete fix.
- A safe sample (pinned versions, `${VAR}` secret references, scoped folder, HTTPS + auth) grading **A (100/100)**.
- Paste or upload your own config — Claude Desktop / Cursor `mcpServers` and VS Code `servers` formats, JSONC comments and trailing commas tolerated.
- One-click **sanitized config**: same file with secrets swapped for `${VAR}` references and dangerous auto-approve removed, plus a downloadable Markdown report.
- Multi-section site: Auditor, Checks catalogue, Fixes, Pricing comparison, and a Guide to where each client's config lives.

## System Architecture

```mermaid
graph LR
    A[MCP config<br/>paste / upload / sample] --> B[JSONC parser<br/>comments + trailing commas]
    B --> C[Server extractor<br/>mcpServers · servers · bare map]
    C --> D[Rule engine<br/>14 checks, 4 severities]
    D --> E[Grade A–F + findings<br/>redacted evidence]
    D --> F[Sanitizer<br/>secrets to VAR refs]
    E --> G[Browser UI / CLI report]
    F --> G
    style A fill:#0b3b4a,color:#e6fbff
    style D fill:#14532d,color:#fff
    style G fill:#14532d,color:#fff
```

## Data Flow: What Happens to a Single Config

```mermaid
sequenceDiagram
    participant U as You
    participant UI as Browser tab
    participant Core as src/core.js
    U->>UI: Paste claude_desktop_config.json
    UI->>Core: auditConfig(text)
    Core->>Core: parseConfig (JSONC-tolerant)
    Core->>Core: extractServers (both client formats)
    Core->>Core: 14 rules per server, secrets redacted
    Core-->>UI: grade, findings, sanitized config
    UI-->>U: Fix list + copy-ready clean config
    Note over UI,Core: No network call carries the config
```

## Pipeline / How It Works Deep Dive

Everything lives in `src/core.js` — pure functions, no I/O:

| Function | What It Does | Key Output |
|---|---|---|
| `parseConfig(text)` | Strips code fences, JSONC comments and trailing commas, then `JSON.parse` | `{ok, config}` or a human error |
| `extractServers(config)` | Finds `mcpServers` (Claude/Cursor), `servers` (VS Code) or a bare server map | Server name → definition map |
| `auditConfig(text)` | Runs all 14 rules per server, scores and grades | `{grade, score, counts, findings, sanitized}` |
| `sanitizeConfig(config)` | Deep-clones and swaps secrets for `${VAR}` refs, strips dangerous auto-approve | Valid JSON string, safe to commit |
| `markdownReport(result)` | Renders the audit as a shareable report | Markdown, secrets never echoed |

### Scoring

| Severity | Penalty | Examples |
|---|---|---|
| Critical | −25 | Hardcoded secret, shell command, privileged Docker, auto-approved delete |
| High | −12 | Unpinned package, filesystem on `/`, remote HTTP, `0.0.0.0` bind |
| Medium | −5 | No auth header, `:latest` image, host networking |
| Low | −2 | Unparseable URL |

Grade: A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F below. Evidence is always redacted (`ghp_••••uv`) — the full secret never appears in findings, reports or logs.

## Data / Corpus / Inputs

- Two built-in samples (`SAMPLE_RISKY`, `SAMPLE_SAFE` in `src/core.js`) plus `data/risky-sample.json`.
- Secret patterns: GitHub (`ghp_`, `github_pat_`), OpenAI-style (`sk-`, `sk-ant-`), AWS (`AKIA`), Slack (`xox*`), Google (`AIza`), private-key blocks, Bearer tokens, and credentialed database URLs — plus name-based detection for `*KEY* / *TOKEN* / *SECRET* / *PASSWORD*` env entries holding real-looking values. `${VAR}` references and placeholders are never flagged.

## Test Scenarios

14 tests, `node --test`, all passing:

- Risky sample grades F with ≥ 4 critical findings; safe sample grades A, 100/100, zero findings.
- Hardcoded token is critical **and** redacted — the full secret appears nowhere in findings or the Markdown report.
- Unpinned vs pinned vs scoped-unpinned packages distinguished correctly.
- VS Code `servers` format, JSONC comments/trailing commas, bare server maps.
- Invalid JSON / empty input fail cleanly with a human error, never a throw.
- Sanitized output removes secrets and dangerous auto-approve and stays valid JSON.
- Secret-in-args and `0.0.0.0` binding flagged; `${VAR}` references not flagged.

## Tech Stack

| Layer | Choice | Why |
|---|---|---|
| Engine | Vanilla JS ES module, 0 dependencies | Auditable in one file, runs anywhere |
| UI | Static multi-page HTML/CSS | No build step, instant load, nothing to trust |
| Tests | `node --test` | Built into Node 20+, zero install |
| CI | GitHub Actions (tests + demo, concurrency, timeout) | Every push verified |
| Hosting | Vercel static | Free, fast, no server holding your config |

## Project Structure

```
mcp-config-audit/
├── index.html          # Home — problem, stats, sample grade
├── auditor.html        # The tool: paste, grade, sanitized config
├── checks.html         # Rule catalogue
├── fixes.html          # Copy-paste fix patterns
├── pricing.html        # Paid scanners vs this, honestly
├── guide.html          # Where each client's config lives
├── style.css           # Shared premium dark theme
├── src/core.js         # Parser, 14 rules, scoring, sanitizer, report
├── tests/core.test.js  # 14 tests
├── data/               # Sample config files
├── run.js              # CLI demo (node run.js)
└── sample-output.txt   # Real demo output
```

## Getting Started

Prerequisites: Node 20+ for tests/CLI; any modern browser for the UI.

```bash
git clone https://github.com/xyvara/mcp-config-audit
cd mcp-config-audit
npm test        # 14 tests
node run.js     # CLI demo: risky sample F, safe sample A
```

Or just open the live demo and paste your config — nothing is uploaded.

## Sample Output

```
===== RISKY SAMPLE: Grade F (0/100) — 5 critical, 4 high, 1 medium =====
[CRITICAL] github: Hardcoded GitHub token in env.GITHUB_PERSONAL_ACCESS_TOKEN
[CRITICAL] files: Auto-approved dangerous tools: write_file, delete_file
[CRITICAL] shell: Server runs through a shell (bash)
[CRITICAL] db: Hardcoded Database URL with password in env.DATABASE_URL
[CRITICAL] db: Container can escape to the host
[HIGH] github: Unpinned package: @modelcontextprotocol/server-github
[HIGH] files: Unpinned package: @modelcontextprotocol/server-filesystem@latest
[HIGH] files: Filesystem access to "/"
[HIGH] remote-tools: Remote server over plain HTTP: tools.example.com
[MEDIUM] db: Unpinned Docker image: mcp/postgres:latest

===== SAFE SAMPLE: Grade A (100/100) — 0 critical, 0 high, 0 medium =====
```

## What Makes MCP Config Audit Different

| | MCP Config Audit | Paid secret scanners | CLI MCP scanners |
|---|---|---|---|
| Price | $0, MIT | $19–25+/dev/month, quote tiers | Free, but install first |
| Your config goes | Nowhere — browser tab only | Their cloud | Your machine |
| Time to first grade | Paste, ~2 seconds | Org onboarding | Install + learn flags |
| Output | Grade + fixes + sanitized config | Alerts in a dashboard | Terminal findings |
| MCP-specific rules | Yes — pinning, auto-approve, filesystem scope | No | Varies |

## Roadmap

- More client formats (Windsurf, Zed, Continue) and per-client fix snippets.
- Known-good publisher list to flag lookalike package names.
- Optional GitHub Action mode: fail CI when a committed `.mcp.json` grades below B.
- Rule contributions welcome — open an issue with a config pattern we miss (redact your secrets first).

## Team / Acknowledgments

Built by **Xyvara Labs** — independent product engineering studio. Research figures: Anthropic, Snyk, GitGuardian, Clutch Security, Trend Micro and Astrix reports as cited above (checked 29 Dec 2026). MCP is an open protocol stewarded by the Agentic AI Foundation under the Linux Foundation; this is an independent tool, not affiliated with Anthropic.
