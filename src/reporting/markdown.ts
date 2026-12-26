/**
 * Markdown Reporter
 * Generates human-readable bug reports in Markdown format
 */

import type { Report, Finding, ScanResult, EvidenceBundle } from "../core/types.js";
import { createLogger } from "../utils/logger.js";

const logger = createLogger("reporter:markdown");

export interface MarkdownReportOptions {
  includeEvidence?: boolean;
  includeScreenshots?: boolean;
  includeHar?: boolean;
  includeConsole?: boolean;
  includeNetwork?: boolean;
  template?: string;
  maxFindingsPerSeverity?: number;
}

/**
 * Generate markdown report from scan results
 */
export function generateMarkdownReport(
  report: Report,
  options: MarkdownReportOptions = {}
): string {
  const {
    includeEvidence = true,
    includeScreenshots = true,
    includeHar = false,
    includeConsole = true,
    includeNetwork = true,
    maxFindingsPerSeverity = 50,
  } = options;
  
  const lines: string[] = [];
  
  // Header
  lines.push(`# Bug Hunt Report: ${report.hackathon}`);
  lines.push("");
  lines.push(`**Report ID:** ${report.id}`);
  lines.push(`**Generated:** ${new Date(report.completedAt).toISOString()}`);
  lines.push(`**Config Hash:** ${report.configHash}`);
  lines.push(`**Scans:** ${report.summary.totalScans}`);
  lines.push(`**Total Findings:** ${report.summary.totalFindings}`);
  lines.push("");
  lines.push("> Detector matches are candidate findings, not confirmed vulnerabilities. Reproduce and verify each one within the applicable rules of engagement before reporting.");
  lines.push("");
  
  // Summary table
  lines.push("## Summary");
  lines.push("");
  lines.push("| Severity | Count |");
  lines.push("|----------|-------|");
  for (const severity of ["critical", "high", "medium", "low", "info"] as const) {
    const count = report.summary.bySeverity[severity] || 0;
    if (count > 0) {
      lines.push(`| ${severity.charAt(0).toUpperCase() + severity.slice(1)} | ${count} |`);
    }
  }
  lines.push("");
  
  lines.push("| Detector | Findings |");
  lines.push("|----------|----------|");
  for (const [detector, count] of Object.entries(report.summary.byDetector).sort((a, b) => b[1] - a[1])) {
    lines.push(`| ${detector} | ${count} |`);
  }
  lines.push("");
  
  lines.push("| Confidence | Count |");
  lines.push("|------------|-------|");
  for (const confidence of ["confirmed", "high", "medium", "low", "false-positive"] as const) {
    const count = report.summary.byConfidence[confidence] || 0;
    if (count > 0) {
      lines.push(`| ${confidence} | ${count} |`);
    }
  }
  lines.push("");
  
  // Scan details
  lines.push("## Scans Performed");
  lines.push("");
  lines.push("| # | URL | Status | Duration | Findings |");
  lines.push("|---|-----|--------|----------|----------|");
  
  for (let i = 0; i < report.scans.length; i++) {
    const scan = report.scans[i];
    lines.push(`| ${i + 1} | ${scan.url} | ${scan.errors.length > 0 ? "⚠️ Errors" : "✅ OK"} | ${scan.durationMs}ms | ${scan.findings.length} |`);
  }
  lines.push("");
  
  // Errors
  const allErrors = report.scans.flatMap(s => s.errors);
  if (allErrors.length > 0) {
    lines.push("## Scan Errors");
    lines.push("");
    for (const error of allErrors) {
      lines.push(`- **${error.phase}:** ${error.error}`);
    }
    lines.push("");
  }
  
  // Findings by severity
  const severityOrder = ["critical", "high", "medium", "low", "info"] as const;
  
  for (const severity of severityOrder) {
    const severityFindings = report.findings.filter(f => f.severity === severity);
    if (severityFindings.length === 0) continue;
    
    lines.push(`## ${severity.charAt(0).toUpperCase() + severity.slice(1)} Severity Findings (${severityFindings.length})`);
    lines.push("");
    
    // Limit findings per severity
    const limitedFindings = severityFindings.slice(0, maxFindingsPerSeverity);
    if (severityFindings.length > maxFindingsPerSeverity) {
      lines.push(`*Showing ${maxFindingsPerSeverity} of ${severityFindings.length} findings*`);
      lines.push("");
    }
    
    for (let i = 0; i < limitedFindings.length; i++) {
      const finding = limitedFindings[i];
      lines.push(`### ${i + 1}. ${finding.title}`);
      lines.push("");
      lines.push(`**Detector:** ${finding.detector} v${finding.detectorVersion}`);
      lines.push(`**Confidence:** ${finding.confidence}`);
      lines.push(`**URL:** ${finding.url}`);
      lines.push(`**Fingerprint:** \`${finding.fingerprint}\``);
      lines.push("");
      lines.push(`**Description:**`);
      lines.push(finding.description);
      lines.push("");
      
      if (finding.reproSteps.length > 0) {
        lines.push(`**Reproduction Steps:**`);
        for (const step of finding.reproSteps) {
          lines.push(`1. ${step}`);
        }
        lines.push("");
      }
      
      if (finding.expectedBehavior) {
        lines.push(`**Expected Behavior:** ${finding.expectedBehavior}`);
        lines.push("");
      }
      
      if (finding.actualBehavior) {
        lines.push(`**Actual Behavior:** ${finding.actualBehavior}`);
        lines.push("");
      }
      
      if (finding.impact) {
        lines.push(`**Impact:** ${finding.impact}`);
        lines.push("");
      }
      
      if (finding.remediation) {
        lines.push(`**Remediation:** ${finding.remediation}`);
        lines.push("");
      }
      
      if (finding.tags.length > 0) {
        lines.push(`**Tags:** ${finding.tags.map(t => `\`${t}\``).join(", ")}`);
        lines.push("");
      }
      
      // Evidence references
      if (includeEvidence) {
        lines.push(`**Evidence References:**`);
        if (finding.evidence.consoleIndices && finding.evidence.consoleIndices.length > 0) {
          lines.push(`- Console entries: ${finding.evidence.consoleIndices.join(", ")}`);
        }
        if (finding.evidence.networkIndices && finding.evidence.networkIndices.length > 0) {
          lines.push(`- Network entries: ${finding.evidence.networkIndices.join(", ")}`);
        }
        if (finding.evidence.domSelectors && finding.evidence.domSelectors.length > 0) {
          lines.push(`- DOM selectors: ${finding.evidence.domSelectors.join(", ")}`);
        }
        if (finding.evidence.performanceMetrics && finding.evidence.performanceMetrics.length > 0) {
          lines.push(`- Performance metrics: ${finding.evidence.performanceMetrics.join(", ")}`);
        }
        if (finding.evidence.securityIssues && finding.evidence.securityIssues.length > 0) {
          lines.push(`- Security issues: ${finding.evidence.securityIssues.join(", ")}`);
        }
        if (finding.evidence.screenshot) {
          lines.push(`- Screenshot: Available`);
        }
        lines.push("");
      }
      
      lines.push("---");
      lines.push("");
    }
  }
  
  // Appendix: Scan evidence (optional, for debugging)
  if (includeEvidence && options.template !== "minimal") {
    lines.push("# Appendix: Scan Evidence");
    lines.push("");
    
    for (let i = 0; i < report.scans.length; i++) {
      const scan = report.scans[i];
      lines.push(`## Scan ${i + 1}: ${scan.url}`);
      lines.push("");
      lines.push(`- **Scan ID:** ${scan.scanId}`);
      lines.push(`- **Timestamp:** ${new Date(scan.timestamp).toISOString()}`);
      lines.push(`- **Duration:** ${scan.durationMs}ms`);
      lines.push(`- **Console Entries:** ${scan.evidence.console.length}`);
      lines.push(`- **Network Requests:** ${scan.evidence.network.length}`);
      lines.push(`- **Screenshot:** ${scan.evidence.screenshot ? "Yes" : "No"}`);
      lines.push(`- **HAR:** ${scan.evidence.har ? "Yes" : "No"}`);
      if (scan.evidence.metadata.visitedUrls?.length) {
        lines.push(`- **Observed in-scope page navigations:** ${scan.evidence.metadata.visitedUrls.join(", ")}`);
      }
      lines.push("");
      
      // Console errors summary
      const errors = scan.evidence.console.filter(c => c.type === "error");
      const warnings = scan.evidence.console.filter(c => c.type === "warning");
      if (errors.length > 0 || warnings.length > 0) {
        lines.push(`### Console Summary`);
        lines.push(`- Errors: ${errors.length}`);
        lines.push(`- Warnings: ${warnings.length}`);
        lines.push("");
        
        if (includeConsole && errors.length > 0) {
          lines.push(`#### Console Errors`);
          for (const err of errors.slice(0, 10)) {
            lines.push(`- \`${err.text}\` (${err.url || "inline"}:${err.lineNumber || "?"})`);
          }
          lines.push("");
        }
      }
      
      // Network failures summary
      const failed = scan.evidence.network.filter(n => n.isFailed || (n.statusCode && n.statusCode >= 400));
      if (failed.length > 0) {
        lines.push(`### Network Failures`);
        lines.push(`- Failed requests: ${failed.length}`);
        lines.push("");
        
        if (includeNetwork) {
          for (const fail of failed.slice(0, 10)) {
            lines.push(`- ${fail.method} ${fail.url} → ${fail.statusCode ? `HTTP ${fail.statusCode}` : fail.errorText || "Failed"}`);
          }
          lines.push("");
        }
      }
      
      // Performance summary
      const vitals = scan.evidence.performance.webVitals;
      if (vitals.lcp || vitals.fid || vitals.cls || vitals.ttfb) {
        lines.push(`### Core Web Vitals`);
        if (vitals.lcp) lines.push(`- LCP: ${Math.round(vitals.lcp)}ms`);
        if (vitals.fid) lines.push(`- FID: ${Math.round(vitals.fid)}ms`);
        if (vitals.cls) lines.push(`- CLS: ${vitals.cls.toFixed(3)}`);
        if (vitals.ttfb) lines.push(`- TTFB: ${Math.round(vitals.ttfb)}ms`);
        if (vitals.fcp) lines.push(`- FCP: ${Math.round(vitals.fcp)}ms`);
        lines.push("");
      }
    }
  }
  
  return lines.join("\n");
}

/**
 * Generate a single finding markdown (for individual bug reports)
 */
export function generateFindingMarkdown(finding: Finding, evidence?: EvidenceBundle): string {
  const lines: string[] = [];
  
  lines.push(`# ${finding.title}`);
  lines.push("");
  lines.push(`**Finding ID:** ${finding.id}`);
  lines.push(`**Fingerprint:** \`${finding.fingerprint}\``);
  lines.push(`**Detector:** ${finding.detector} v${finding.detectorVersion}`);
  lines.push(`**Severity:** ${finding.severity.toUpperCase()}`);
  lines.push(`**Confidence:** ${finding.confidence}`);
  lines.push(`**URL:** ${finding.url}`);
  lines.push(`**Found:** ${new Date(finding.createdAt).toISOString()}`);
  lines.push("");
  
  lines.push(`## Description`);
  lines.push(finding.description);
  lines.push("");
  
  if (finding.reproSteps.length > 0) {
    lines.push(`## Reproduction Steps`);
    for (const step of finding.reproSteps) {
      lines.push(`1. ${step}`);
    }
    lines.push("");
  }
  
  if (finding.expectedBehavior) {
    lines.push(`## Expected Behavior`);
    lines.push(finding.expectedBehavior);
    lines.push("");
  }
  
  if (finding.actualBehavior) {
    lines.push(`## Actual Behavior`);
    lines.push(finding.actualBehavior);
    lines.push("");
  }
  
  if (finding.impact) {
    lines.push(`## Impact`);
    lines.push(finding.impact);
    lines.push("");
  }
  
  if (finding.remediation) {
    lines.push(`## Remediation`);
    lines.push(finding.remediation);
    lines.push("");
  }
  
  if (finding.tags.length > 0) {
    lines.push(`## Tags`);
    lines.push(finding.tags.map(t => `- \`${t}\``).join("\n"));
    lines.push("");
  }
  
  return lines.join("\n");
}