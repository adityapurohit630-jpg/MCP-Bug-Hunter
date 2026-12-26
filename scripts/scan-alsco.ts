#!/usr/bin/env tsx
/**
 * ALSCO / Secure Gateway Bug Hunter Scan Script
 * Run: npx tsx scripts/scan-alsco.ts
 * 
 * ALSCO Program Rules:
 * - Scope: alscotoday.com + *.alscotoday.com
 * - Out of scope: firewallgateway.com, *.checksw.com (subdomain takeovers)
 * - Test environment for Secure Gateway bypass: http://checksw.com
 * - Required: Full PoC with video recording
 * - Out of scope issues: missing headers, cookie flags, CORS, clickjacking, CSRF, etc.
 * - "Full hack scenario" required (e.g., edit index page, download database)
 */

import { loadConfig } from "../src/config/loader.js";
import { isUrlInScope } from "../src/core/session.js";
import { detectorRegistry, runDetectors } from "../src/detectors/index.js";
import { createSession, closeSession, navigateWithScope } from "../src/core/session.js";
import { startEvidenceCapture } from "../src/core/collector.js";
import { createReport, deduplicateFindings } from "../src/core/dedupe.js";
import { generateMarkdownReport, generateJsonReport } from "../src/reporting/index.js";
import { writeFileSync, mkdirSync } from "fs";
import { join } from "path";
import { v4 as uuidv4 } from "uuid";

// Import all detectors
import "../src/detectors/console-errors.js";
import "../src/detectors/network-failures.js";
import "../src/detectors/security-headers.js";
import "../src/detectors/broken-links.js";
import "../src/detectors/mixed-content.js";
import "../src/detectors/accessibility.js";
import "../src/detectors/performance.js";

// ALSCO target pages (in-scope)
const ALSCO_PAGES = [
  "http://alscotoday.com",
];

// Secure Gateway test environment (for bypass testing only - NOT for submission)
const SECURE_GATEWAY_TEST = "http://checksw.com";

async function scanPage(
  session: Awaited<ReturnType<typeof createSession>>,
  url: string,
  config: any,
  scanId: string
) {
  console.log(`\n🔍 Scanning: ${url}`);

  // Scope check
  if (!isUrlInScope(url, config.scope)) {
    console.log(`  ⛔ OUT OF SCOPE: ${url}`);
    console.log(`     Allowed domains: ${config.scope.allowed_domains.join(", ")}`);
    return null;
  }

  const evidenceCapture = await startEvidenceCapture(session.page, session.cdpSession);
  let navResult: { success: boolean; error?: string; responseCode?: number };

  try {
    const response = await session.page.goto(url, {
      waitUntil: "domcontentloaded",
      timeout: 30000,
    });
    navResult = { success: true, responseCode: response.status() };
  } catch (err) {
    navResult = { success: false, error: err instanceof Error ? err.message : String(err) };
  }

  if (!navResult.success) {
    console.log(`  ❌ Navigation failed: ${navResult.error}`);
    return null;
  }

  const evidence = await evidenceCapture.collect(url, {
    captureScreenshot: true,
    captureHar: true,
  });
  evidenceCapture.dispose();

  const enabledDetectors = detectorRegistry.getAll().filter((d) => {
    const cfg = config.detectors[d.name];
    return cfg?.enabled !== false;
  });
  const findings = await runDetectors(evidence, enabledDetectors, config.detectors);
  const deduped = deduplicateFindings(findings, {
    enabled: config.dedupe.enabled,
    groupByFingerprint: config.dedupe.group_by_fingerprint,
  });

  console.log(`  ✅ Found ${deduped.findings.length} candidate findings`);
  for (const f of deduped.findings) {
    console.log(`     • [${f.severity}] ${f.detector}: ${f.title}`);
  }

  return { url, evidence, findings: deduped.findings };
}

async function main() {
  console.log("🚀 ALSCO / Secure Gateway Bug Hunter Scan");
  console.log("=".repeat(60));
  console.log("📋 Program: ALSCO Secure Gateway Bug Bounty");
  console.log("🎯 Scope: alscotoday.com + *.alscotoday.com");
  console.log("🚫 Out of scope: firewallgateway.com, *.checksw.com");
  console.log("🧪 Test env (bypass only): http://checksw.com");
  console.log("⚠️  Full hack scenario required for bounty eligibility");
  console.log("=".repeat(60));

  // Load config
  const config = loadConfig("alsco-bounty");

  // Create session
  const session = await createSession({
    config: config.browser,
    scope: config.scope,
    crawler: config.crawler,
  });

  const scanResults: any[] = [];

  try {
    for (const url of ALSCO_PAGES) {
      const result = await scanPage(session, url, config, uuidv4());
      if (result) scanResults.push(result);
    }

    // Create aggregated report
    const scanResultsTyped = scanResults.map((r) => ({
      scanId: uuidv4(),
      url: r.url,
      normalizedUrl: new URL(r.url).toString(),
      timestamp: Date.now(),
      durationMs: 0,
      evidence: r.evidence,
      findings: r.findings,
      errors: [],
    }));

    const report = createReport(config.metadata.name, "alsco-bounty", scanResultsTyped, {
      enabled: config.dedupe.enabled,
      groupByFingerprint: config.dedupe.group_by_fingerprint,
    });

    // Save to disk
    const reportDir = join("reports", "alsco-bounty", report.id);
    mkdirSync(reportDir, { recursive: true });

    const mdReport = generateMarkdownReport(report);
    const jsonReport = generateJsonReport(report, { pretty: true });

    writeFileSync(join(reportDir, "report.md"), mdReport, "utf-8");
    writeFileSync(join(reportDir, "report.json"), jsonReport, "utf-8");

    for (const scan of report.scans) {
      if (scan.evidence.screenshot) {
        writeFileSync(join(reportDir, `${scan.scanId}.png`), scan.evidence.screenshot);
      }
    }

    console.log("\n" + "=".repeat(60));
    console.log("📊 SCAN COMPLETE");
    console.log("=".repeat(60));
    console.log(`Report ID: ${report.id}`);
    console.log(`Pages scanned: ${report.summary.totalScans}`);
    console.log(`Candidate findings: ${report.summary.totalFindings}`);
    console.log(`By severity:`, JSON.stringify(report.summary.bySeverity));
    console.log(`By detector:`, JSON.stringify(report.summary.byDetector));
    console.log(`Reports saved to: ${reportDir}`);

    console.log("\n" + "!".repeat(60));
    console.log("⚠️  ALSCO PROGRAM REQUIREMENTS - READ CAREFULLY");
    console.log("!".repeat(60));
    console.log("1. Server findings are CANDIDATES only - NOT confirmed bugs");
    console.log("2. You must MANUALLY VERIFY each finding in your browser");
    console.log("3. ALSCO requires FULL PoC with video recording");
    console.log("4. 'Full hack scenario' required (e.g., edit index, download DB)");
    console.log("5. Secure Gateway bypasses → test on http://checksw.com only");
    console.log("6. Checksw.com results are Informative only, not bounty eligible");
    console.log("7. Out of scope: missing headers, cookie flags, CORS, clickjacking, CSRF");
    console.log("8. firewallgateway.com is OUT OF SCOPE (redirect page)");
    console.log("9. Submit via HackerOne with required format");
    console.log("!".repeat(60));

    console.log("\n📝 REQUIRED REPORT FORMAT:");
    console.log("   - Affected target, feature, or URL:");
    console.log("   - Description of problem:");
    console.log("   - Impact of the issue:");
    console.log("   - Steps to reproduce:");
    console.log("   - Proof of Concept:");
    console.log("   - Is knowledge of this issue currently public?");
  } finally {
    await closeSession(session);
  }
}

main().catch((err) => {
  console.error("❌ Scan failed:", err);
  process.exit(1);
});