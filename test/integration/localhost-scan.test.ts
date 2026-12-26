/**
 * Integration test: Real browser scan of a local HTML page.
 * Serves a test page on localhost, runs scan_page, verifies 4 known issues.
 */

import { describe, expect, it, afterAll, beforeAll } from "vitest";
import { createServer } from "http";
import { readFileSync } from "fs";
import { join } from "path";
import { detectorRegistry, runDetectors } from "../../src/detectors/index.js";

// Import all detectors so they self-register
import "../../src/detectors/console-errors.js";
import "../../src/detectors/network-failures.js";
import "../../src/detectors/security-headers.js";
import "../../src/detectors/broken-links.js";
import "../../src/detectors/mixed-content.js";
import "../../src/detectors/accessibility.js";
import "../../src/detectors/performance.js";
import { createSession, closeSession } from "../../src/core/session.js";
import { startEvidenceCapture } from "../../src/core/collector.js";
import { deduplicateFindings } from "../../src/core/dedupe.js";
import type { HackathonConfig } from "../../src/core/types.js";

const PORT = 8766;
const TEST_HTML = readFileSync(join(__dirname, "../fixtures/test-page.html"), "utf-8");

// Test-specific scope allowing localhost
const testScope = {
  allowed_domains: ["localhost", "127.0.0.1"],
  excluded_paths: [],
  required_headers: {},
};

const testCrawler = {
  max_pages: 1,
  max_depth: 0,
  delay_ms: 0,
  respect_robots_txt: false,
  stay_in_scope: true,
};

const testConfig: HackathonConfig = {
  metadata: { name: "test-localhost", version: "1.0", description: "Local test config" },
  browser: {
    default_mode: "launch",
    attach_port: 9222,
    headless: true,
    viewport: { width: 1280, height: 720 },
    user_data_dir: null,
  },
  crawler: testCrawler,
  scope: testScope,
  severity: {
    levels: ["critical", "high", "medium", "low", "info"],
    labels: { critical: "P0", high: "P1", medium: "P2", low: "P3", info: "P4" },
  },
  detectors: {
    console_errors: { enabled: true, min_level: "warning", ignore_patterns: [] },
    network_failures: { enabled: true, ignore_status_codes: [404, 429], ignore_url_patterns: [] },
    security_headers: { enabled: false },
    broken_links: { enabled: true, check_external: false, ignore_patterns: [] },
    mixed_content: { enabled: true, check_passive: true, check_active: true, ignore_domains: [] },
    accessibility: { enabled: true, standard: "WCAG21AA", included_tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"], excluded_tags: ["best-practice"], min_severity: "minor" },
    performance: { enabled: true, thresholds: { lcp: 4000, fid: 100, cls: 0.25, ttfb: 800, max_js_size_kb: 500, max_css_size_kb: 200, max_image_size_kb: 1000 }, check_resource_sizes: true, check_third_party: true },
  },
  reporting: { format: "markdown", output_dir: "./reports/test-localhost/${timestamp}", include_screenshots: false, include_har: false, include_console: true, include_network: true, template: "default" },
  dedupe: { enabled: true, group_by_fingerprint: true },
  mcp: { server_name: "bug-hunter", server_version: "1.0.0", max_tool_output_chars: 8000 },
};

let server: ReturnType<typeof createServer>;

beforeAll(async () => {
  server = createServer((req, res) => {
    if (req.url === "/api/nonexistent-endpoint") {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "internal server error" }));
      return;
    }
    if (req.url === "/nonexistent-page.html") {
      res.writeHead(404, { "Content-Type": "text/html" });
      res.end("<html><body>404 Not Found</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(TEST_HTML);
  });
  await new Promise<void>((resolve) => server.listen(PORT, resolve));
}, 10000);

afterAll(async () => {
  if (server) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}, 10000);

it("finds 4 known issues on localhost test page", async () => {
  const url = `http://localhost:${PORT}/test-page.html`;

  // Create session
  const session = await createSession({
    config: testConfig.browser,
    scope: testScope,
    crawler: testConfig.crawler,
  });

  try {
    // Start evidence capture BEFORE navigation so initial-load events are captured
    const evidenceCapture = await startEvidenceCapture(session.page, session.cdpSession);
    let navResult: { success: boolean; error?: string; responseCode?: number };
    try {
      const response = await session.page.goto(url, { waitUntil: "domcontentloaded", timeout: 15000 });
      navResult = { success: true, responseCode: response.status() };
    } catch (err) {
      navResult = { success: false, error: err instanceof Error ? err.message : String(err) };
    }

    expect(navResult.success).toBe(true, `Navigation failed: ${navResult.error}`);

    // Collect evidence
    const evidence = await evidenceCapture.collect(url, {
      captureScreenshot: false,
      captureHar: false,
    });
    evidenceCapture.dispose();

    console.log(`\n=== Evidence: ${evidence.console.length} console, ${evidence.network.length} network, ${evidence.dom.links.length} links ===`);
    for (const c of evidence.console) {
      console.log(`  Console [${c.type}]: ${c.text}`);
    }
    for (const n of evidence.network) {
      console.log(`  Network [${n.statusCode ?? "failed"}] ${n.method} ${n.url}`);
    }

    // Run all detectors
    const enabledDetectors = detectorRegistry.getAll().filter((d) => {
      const cfg = testConfig.detectors[d.name];
      return cfg?.enabled !== false;
    });
    const findings = await runDetectors(evidence, enabledDetectors, testConfig.detectors);

    // Dedupe
    const deduped = deduplicateFindings(findings, { enabled: true, groupByFingerprint: true });

    console.log(`\n=== Found ${deduped.findings.length} findings ===`);
    for (const f of deduped.findings) {
      console.log(`  - [${f.severity}] ${f.detector}: ${f.title}`);
    }

    // Check we have findings from expected detectors
    const detectorNames = deduped.findings.map((f) => f.detector);

    // Issue 1: Console error
    expect(detectorNames).toContain("console_errors");

    // Issue 2: Broken link (the /nonexistent-page.html link will 404 when checked)
    expect(detectorNames).toContain("broken_links");

    // Issue 3: Missing alt text
    expect(detectorNames).toContain("accessibility");

    // Issue 4: Failing network request (404 from /api/nonexistent-endpoint)
    expect(detectorNames).toContain("network_failures");

    // Verify total findings >= 4 (one per issue type)
    expect(deduped.findings.length).toBeGreaterThanOrEqual(4);

    // Verify specific finding details
    const consoleFindings = deduped.findings.filter((f) => f.detector === "console_errors");
    expect(consoleFindings.length).toBeGreaterThan(0);
    expect(consoleFindings[0].title).toContain("Console");

    const brokenLinkFindings = deduped.findings.filter((f) => f.detector === "broken_links");
    expect(brokenLinkFindings.length).toBeGreaterThan(0);

    const a11yFindings = deduped.findings.filter((f) => f.detector === "accessibility");
    expect(a11yFindings.length).toBeGreaterThan(0);

    const networkFindings = deduped.findings.filter((f) => f.detector === "network_failures");
    expect(networkFindings.length).toBeGreaterThan(0);
  } finally {
    await closeSession(session);
  }
}, 30000);