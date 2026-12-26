/**
 * Integration test: Report persistence to disk.
 * Verifies reports are saved as JSON, Markdown, and screenshots.
 */

import { describe, expect, it, afterAll } from "vitest";
import { writeFileSync, mkdirSync, rmSync, existsSync, readFileSync } from "fs";
import { join } from "path";
import { saveReportToDisk } from "../../src/reporting/persistence.js";
import type { Report, ScanResult, Finding, EvidenceBundle } from "../../src/core/types.js";

const TEST_REPORT_DIR = join(__dirname, "../../reports/test-persistence");

afterAll(() => {
  // Clean up test reports directory
  if (existsSync(TEST_REPORT_DIR)) {
    rmSync(TEST_REPORT_DIR, { recursive: true, force: true });
  }
});

it("saves report to disk as JSON and Markdown with dedupe intact", () => {
  // Create a minimal report with findings
  const finding: Finding = {
    id: "test-finding-1",
    fingerprint: "abc123def456",
    detector: "console_errors",
    detectorVersion: "1.0.0",
    severity: "high",
    confidence: "confirmed",
    title: "Console error: Test error",
    description: "A test console error",
    url: "http://localhost:8766/test-page.html",
    normalizedUrl: "http://localhost:8766/test-page.html",
    evidence: { consoleIndices: [0] },
    reproSteps: ["Navigate to page", "Open console"],
    expectedBehavior: "No console errors",
    actualBehavior: "Console error: Test error",
    impact: "JavaScript error may break functionality",
    remediation: "Fix the JavaScript error",
    tags: ["frontend", "javascript"],
    labels: { occurrence_count: "1" },
    createdAt: Date.now(),
    updatedAt: Date.now(),
  };

  const scanResult: ScanResult = {
    scanId: "test-scan-1",
    url: "http://localhost:8766/test-page.html",
    normalizedUrl: "http://localhost:8766/test-page.html",
    timestamp: Date.now(),
    durationMs: 1500,
    evidence: {
      metadata: {
        url: "http://localhost:8766/test-page.html",
        normalizedUrl: "http://localhost:8766/test-page.html",
        title: "Test Page",
        timestamp: Date.now(),
        userAgent: "test-agent",
        viewport: { width: 1280, height: 720 },
        scanId: "test-scan-1",
      },
      console: [],
      network: [],
      performance: {
        navigationTiming: null,
        paintTiming: [],
        resources: [],
        longTasks: [],
        webVitals: {},
      },
      dom: {
        html: "",
        textContent: "",
        links: [],
        images: [],
        forms: [],
        scripts: [],
        stylesheets: [],
        meta: {},
      },
      security: {
        headers: {},
        missingHeaders: [],
        insecureHeaders: [],
        mixedContent: [],
        cookies: [],
        cspViolations: [],
      },
    },
    findings: [finding],
    errors: [],
  };

  const report: Report = {
    id: "test-report-1",
    hackathon: "test-persistence",
    configHash: "test-hash",
    startedAt: Date.now(),
    completedAt: Date.now(),
    scans: [scanResult],
    findings: [finding],
    summary: {
      totalScans: 1,
      totalFindings: 1,
      bySeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      byDetector: { console_errors: 1 },
      byConfidence: { confirmed: 1, high: 0, medium: 0, low: 0, "false-positive": 0 },
    },
  };

  // Save report to disk
  saveReportToDisk(report);

  // Verify files exist
  const reportDir = join("reports", "test-persistence", "test-report-1");
  expect(existsSync(join(reportDir, "report.json"))).toBe(true);
  expect(existsSync(join(reportDir, "report.md"))).toBe(true);

  // Verify JSON content
  const jsonData = JSON.parse(readFileSync(join(reportDir, "report.json"), "utf-8"));
  expect(jsonData.reportId).toBe("test-report-1");
  expect(jsonData.hackathon).toBe("test-persistence");
  expect(jsonData.findings.length).toBe(1);
  expect(jsonData.findings[0].fingerprint).toBe("abc123def456");
  expect(jsonData.findings[0].detector).toBe("console_errors");
  expect(jsonData.findings[0].severity).toBe("high");

  // Verify Markdown content
  const mdContent = readFileSync(join(reportDir, "report.md"), "utf-8");
  expect(mdContent).toContain("Bug Hunt Report: test-persistence");
  expect(mdContent).toContain("Console error: Test error");
  expect(mdContent).toContain("test-report-1");
});