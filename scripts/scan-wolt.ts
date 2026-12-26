#!/usr/bin/env tsx
/**
 * Wolt.com Bug Hunter Scan Script
 * Run: npx tsx scripts/scan-wolt.ts
 * 
 * This script:
 * 1. Loads the Wolt bounty config
 * 2. Scans key Wolt pages for bugs
 * 3. Crawls within scope
 * 4. Generates Markdown + JSON reports
 * 5. Saves everything to reports/wolt-bounty/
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

// Import all detectors so they self-register
import "../src/detectors/console-errors.js";
import "../src/detectors/network-failures.js";
import "../src/detectors/security-headers.js";
import "../src/detectors/broken-links.js";
import "../src/detectors/mixed-content.js";
import "../src/detectors/accessibility.js";
import "../src/detectors/performance.js";

// Wolt target pages (in-scope)
const WOLT_PAGES = [
  "https://wolt.com/en/discover",
  "https://wolt.com/en/fin/helsinki",
  "https://wolt.com/en/fin/helsinki/venue/test-670e7897e3c56dcc5b5a0989-sh0p",
];

async function scanPage(
  session: Awaited<ReturnType<typeof createSession>>,
  url: string,
  config: any,
  scanId: string
) {
  console.log(`\n🔍 Scanning: ${url}`);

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
    captureHar: false,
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

  console.log(`  ✅ Found ${deduped.findings.length} findings`);
  for (const f of deduped.findings) {
    console.log(`     • [${f.severity}] ${f.detector}: ${f.title}`);
  }

  return { url, evidence, findings: deduped.findings, durationMs: Date.now() - Date.now() };
}

async function main() {
  console.log("🚀 Wolt.com Bug Hunter Scan");
  console.log("=".repeat(50));

  // Load config
  const config = loadConfig("wolt-bounty");
  console.log(`📋 Config: ${config.metadata.name} v${config.metadata.version}`);
  console.log(`🎯 Scope: ${config.scope.allowed_domains.join(", ")}`);
  console.log(`🔑 Header: X-HackerOne-Research: ${config.metadata.hackerone_username}`);

  // Create session
  const session = await createSession({
    config: config.browser,
    scope: config.scope,
    crawler: config.crawler,
  });

  const scanResults: any[] = [];
  const startTime = Date.now();

  try {
    for (const url of WOLT_PAGES) {
      if (!isUrlInScope(url, config.scope)) {
        console.log(`\n⛔ Out of scope: ${url}`);
        continue;
      }
      const result = await scanPage(session, url, config, uuidv4());
      if (result) scanResults.push(result);
    }

    // Create aggregated report
    const scanResultsTyped = scanResults.map((r) => ({
      scanId: uuidv4(),
      url: r.url,
      normalizedUrl: new URL(r.url).toString(),
      timestamp: Date.now(),
      durationMs: r.durationMs,
      evidence: r.evidence,
      findings: r.findings,
      errors: [],
    }));

    const report = createReport(config.metadata.name, "wolt-bounty", scanResultsTyped, {
      enabled: config.dedupe.enabled,
      groupByFingerprint: config.dedupe.group_by_fingerprint,
    });

    // Save to disk
    const reportDir = join("reports", "wolt-bounty", report.id);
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

    console.log("\n" + "=".repeat(50));
    console.log("📊 SCAN COMPLETE");
    console.log("=".repeat(50));
    console.log(`Report ID: ${report.id}`);
    console.log(`Pages scanned: ${report.summary.totalScans}`);
    console.log(`Unique findings: ${report.summary.totalFindings}`);
    console.log(`By severity:`, JSON.stringify(report.summary.bySeverity));
    console.log(`By detector:`, JSON.stringify(report.summary.byDetector));
    console.log(`Reports saved to: ${reportDir}`);
    console.log("\n⚠️  MANUAL VERIFICATION REQUIRED");
    console.log("   Review each finding before submitting to HackerOne");
    console.log("   Check Wolt's out-of-scope list");
    console.log("   Reproduce each bug manually");
  } finally {
    await closeSession(session);
  }
}

main().catch((err) => {
  console.error("❌ Scan failed:", err);
  process.exit(1);
});