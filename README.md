# MCP Bug Hunter Server

A reusable, configurable Model Context Protocol (MCP) server that drives Chrome via Playwright/CDP to automatically detect, classify, deduplicate, and report bugs on web pages. Designed for security researchers and bug bounty hunters with layered YAML rule configs.

**Status:** v1.0 — TypeScript build and stdio MCP smoke checks pass.

## What It Does

1. **Connects to Chrome** via Playwright (attach mode via CDP, or launches a clean isolated profile)
2. **Visits pages** within an enforced scope allowlist, blocking out-of-scope navigation
3. **Collects evidence**: console logs, network requests/responses, DOM snapshot, performance metrics, security headers, screenshots
4. **Runs detectors** against the evidence bundle (detector matches are candidates, not verified bugs)
5. **Deduplicates findings** by stable fingerprint
6. **Generates reports** in Markdown, JSON, NDJSON, or SARIF format
7. **Exposes everything via MCP** (stdio transport) for use with Claude, Cursor, Cline, etc.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    MCP Server (stdio)                       │
│  scan_page  scan_domain  scan_github_repo  scan_local_path │
│  load_config  generate_report  list_detectors               │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                  Session Manager (Playwright)               │
│  Launch (temp profile)  │  Attach (CDP port 9222)          │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                  Evidence Collector                          │
│  console • network • DOM • security • performance • screenshot│
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                  Pure Detectors                              │
│  console_errors • network_failures • security_headers        │
│  broken_links • mixed_content • accessibility • performance  │
│  active_injection • open_redirect • code_analysis            │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│              Deduplication → Reporting                       │
│  Fingerprint-based grouping → Markdown / JSON / SARIF       │
└─────────────────────────────────────────────────────────────┘
```

## Installation

```bash
# Clone or navigate to the project
cd mcp-bug-hunter

# Install dependencies
npm install

# Build TypeScript
npm run build

# Run in dev mode
npm run dev
```

**Requirements:**
- Node.js 22 LTS or higher
- Chrome/Chromium installed; install Playwright's browser with `npx playwright install chromium` if needed
- A running Chrome instance with remote debugging port (for attach mode)

## Configuration

Configuration uses **layered YAML with `extends: base`**. The base config provides shared defaults; each program extends it with scope, rules, and overrides.

### Base Config (`configs/base.yaml`)

Shared defaults for all programs:
- Browser: launch mode with temp profile (isolated from your daily browser)
- Crawler: 50 max pages, 3 depth, 1000ms delay
- Severity: critical → P0, high → P1, medium → P2, low → P3, info → P4
- Detectors: configurable per program
- Reporting: Markdown + JSON, screenshots enabled
- Deduplication: enabled, grouped by fingerprint

### Program Config

Create a YAML file that extends base:

```yaml
extends: base

metadata:
  name: "my-program"
  version: "1.0"
  description: "My bug bounty program config"

scope:
  allowed_domains:
    - "example.com"
    - "*.example.com"
  excluded_paths:
    - "/api/internal/*"
    - "/admin/*"
  required_headers: {}

detectors:
  console_errors:
    enabled: true
    min_level: "warning"
  security_headers:
    enabled: true

crawler:
  max_pages: 50
  max_depth: 3
  delay_ms: 2000
  respect_robots_txt: true
```

Load via MCP: `load_config` with `configName: "my-program"`

### Example Config (`configs/wolt-bounty.yaml`)

An example config file is provided as a template. Copy it and customize for your target program.

## MCP Tools

All tools communicate over stdio.

| Tool | Description | Key Params |
|------|-------------|------------|
| `scan_page` | Scan a single URL for bugs | `url`, `config`, `options` |
| `scan_domain` | Crawl and scan multiple pages on a domain | `startUrl`, `config`, `options` |
| `scan_github_repo` | Scan a GitHub repository for security vulnerabilities | `repo`, `branch`, `token`, `max_files` |
| `scan_local_path` | Scan a local directory for security vulnerabilities | `path`, `max_files`, `file_extensions` |
| `load_config` | Load and validate a program configuration | `configName` |
| `generate_report` | Generate a report from a previous scan | `reportId`, `format` |
| `list_detectors` | List all available detectors | `enabledOnly`, `tags` |
| `list_configs` | List available configurations | none |
| `test_selector` | Test a CSS selector against a page's DOM | `url`, `selector`, `config` |
| `start_workflow_capture` | Start passive evidence capture | `url`, `config`, `attachPort` |
| `stop_workflow_capture` | Stop capture and create a report | `captureId` |

### Manual Workflow Observation

The `start_workflow_capture` and `stop_workflow_capture` tools let you manually interact with a target while the server passively observes console and network evidence. You perform the actions; the server only watches.

1. Start Chrome with a dedicated profile: `--remote-debugging-port=9222 --user-data-dir=<dedicated-test-profile>`
2. Call `start_workflow_capture` with an in-scope URL
3. Perform your manual testing in the same tab
4. Call `stop_workflow_capture` to analyze the evidence

## Detectors

All detectors produce **candidate findings** that require manual verification before reporting.

| Detector | Description |
|----------|-------------|
| `console_errors` | JavaScript console errors, warnings, uncaught exceptions |
| `network_failures` | Failed network requests, HTTP errors, timeouts, CORS issues |
| `security_headers` | Missing or misconfigured security headers |
| `broken_links` | 404, 5xx, timeout, and DNS errors on links |
| `mixed_content` | HTTP resources loaded on HTTPS pages |
| `accessibility` | WCAG violations from DOM snapshot |
| `performance` | Core Web Vitals violations, large resources |
| `active_injection` | SQL injection, XSS, command injection points (candidate, manual verify) |
| `open_redirect` | Open redirect vulnerabilities in URL parameters (candidate, manual verify) |
| `code_analysis` | Security patterns in source code (candidate, manual verify) |

Active detectors (`active_injection`, `open_redirect`, `code_analysis`) are disabled by default. Enable them in your config when you want candidate findings for manual verification.

## Security Model

1. **Navigation scope enforced in code** — blocks out-of-scope main-frame navigation
2. **Page content treated as untrusted** — no prompt injection from page content
3. **Isolated browser profile** — launch mode uses a fresh temp Chrome profile
4. **Attach mode is opt-in** — use a separate Chrome profile dedicated to testing
5. **Passive scan behavior** — no clicks, form submissions, or state changes
6. **Crawl limits** — respects configured max pages, depth, and delay

## Usage Examples

### Build & Test Locally

```bash
# Build
npm run build

# Validate config
npm run config:validate -- --config my-program

# List detectors
# (via MCP tool: list_detectors)

# Scan a single page
# (via MCP tool: scan_page with url: https://example.com)
```

### Scan a Local Directory

```bash
# (via MCP tool: scan_local_path with path: ./my-project)
```

### Generate Report

```json
{
  "name": "generate_report",
  "arguments": {
    "reportId": "<uuid-from-scan>",
    "format": "markdown"
  }
}
```

## Development

### Project Structure

```
mcp-bug-hunter/
├── configs/           # YAML program configs
├── src/
│   ├── core/          # Types, session, collector, dedupe, github-scanner
│   ├── config/        # Zod schemas + loader
│   ├── detectors/     # Pure detector functions
│   ├── reporting/     # Markdown, JSON, SARIF formatters
│   ├── utils/         # Logger (stderr-only)
│   └── server.ts      # MCP server entry point
├── scripts/           # Development utilities
├── test/              # Unit tests
├── package.json
├── tsconfig.json
└── README.md
```

### Adding a New Detector

1. Create `src/detectors/my-detector.ts`
2. Extend `BaseDetector`
3. Implement `detect(evidence, config) => Finding[]`
4. Register with `detectorRegistry.register(new MyDetector())`
5. Add config defaults to `base.yaml`

### Running Tests

```bash
npm test          # Run Vitest
npm run test:watch # Watch mode
```

## License

MIT

## Important

Detector matches are **candidate findings**, not confirmed vulnerabilities. Always manually verify and reproduce findings before reporting them to any bug bounty program. Follow each program's rules of engagement and scope requirements.