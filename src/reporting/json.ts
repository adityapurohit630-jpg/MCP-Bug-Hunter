/**
 * JSON Reporter
 * Generates machine-readable bug reports in JSON format
 */

import type { Report, Finding, ScanResult, EvidenceBundle } from "../core/types.js";
import { createLogger } from "../utils/logger.js";

const logger = createLogger("reporter:json");

export interface JsonReportOptions {
  pretty?: boolean;
  includeEvidence?: boolean;
  includeRawEvidence?: boolean;
  includeScans?: boolean;
}

/**
 * Generate JSON report from scan results
 */
export function generateJsonReport(
  report: Report,
  options: JsonReportOptions = {}
): string {
  const {
    pretty = true,
    includeEvidence = true,
    includeRawEvidence = false,
    includeScans = true,
  } = options;
  
  const output: any = {
    reportId: report.id,
    hackathon: report.hackathon,
    configHash: report.configHash,
    generatedAt: new Date(report.completedAt).toISOString(),
    startedAt: new Date(report.startedAt).toISOString(),
    completedAt: new Date(report.completedAt).toISOString(),
    summary: report.summary,
    interpretation: "Detector matches are candidate findings, not confirmed vulnerabilities. Reproduce and verify each one within the applicable rules of engagement before reporting.",
    findings: report.findings.map(f => serializeFinding(f, includeEvidence)),
  };
  
  if (includeScans) {
    output.scans = report.scans.map(s => serializeScan(s, includeRawEvidence));
  }
  
  return pretty ? JSON.stringify(output, null, 2) : JSON.stringify(output);
}

/**
 * Serialize a finding for JSON output
 */
function serializeFinding(finding: Finding, includeEvidence: boolean): any {
  const serialized: any = {
    id: finding.id,
    fingerprint: finding.fingerprint,
    detector: finding.detector,
    detectorVersion: finding.detectorVersion,
    severity: finding.severity,
    confidence: finding.confidence,
    title: finding.title,
    description: finding.description,
    url: finding.url,
    normalizedUrl: finding.normalizedUrl,
    reproSteps: finding.reproSteps,
    expectedBehavior: finding.expectedBehavior,
    actualBehavior: finding.actualBehavior,
    impact: finding.impact,
    remediation: finding.remediation,
    tags: finding.tags,
    labels: finding.labels,
    createdAt: new Date(finding.createdAt).toISOString(),
    updatedAt: new Date(finding.updatedAt).toISOString(),
  };
  
  if (includeEvidence) {
    serialized.evidence = finding.evidence;
  }
  
  return serialized;
}

/**
 * Serialize a scan result for JSON output
 */
function serializeScan(scan: ScanResult, includeRawEvidence: boolean): any {
  const serialized: any = {
    scanId: scan.scanId,
    url: scan.url,
    normalizedUrl: scan.normalizedUrl,
    timestamp: new Date(scan.timestamp).toISOString(),
    durationMs: scan.durationMs,
    findingsCount: scan.findings.length,
    errors: scan.errors,
  };
  
  if (includeRawEvidence) {
    serialized.evidence = {
      metadata: scan.evidence.metadata,
      consoleCount: scan.evidence.console.length,
      networkCount: scan.evidence.network.length,
      hasScreenshot: !!scan.evidence.screenshot,
      hasHar: !!scan.evidence.har,
      performance: scan.evidence.performance,
      domSummary: {
        linksCount: scan.evidence.dom.links.length,
        imagesCount: scan.evidence.dom.images.length,
        formsCount: scan.evidence.dom.forms.length,
        scriptsCount: scan.evidence.dom.scripts.length,
        stylesheetsCount: scan.evidence.dom.stylesheets.length,
      },
      security: {
        headersCount: Object.keys(scan.evidence.security.headers).length,
        missingHeaders: scan.evidence.security.missingHeaders.length,
        mixedContentCount: scan.evidence.security.mixedContent.length,
        cookiesCount: scan.evidence.security.cookies.length,
      },
    };
  } else {
    serialized.evidence = {
      consoleCount: scan.evidence.console.length,
      networkCount: scan.evidence.network.length,
      hasScreenshot: !!scan.evidence.screenshot,
      hasHar: !!scan.evidence.har,
    };
  }
  
  return serialized;
}

/**
 * Generate JSON Lines (NDJSON) for streaming
 */
export function generateNdjsonReport(report: Report): string {
  const lines: string[] = [];
  
  // Metadata line
  lines.push(JSON.stringify({
    type: "metadata",
    reportId: report.id,
    hackathon: report.hackathon,
    configHash: report.configHash,
    generatedAt: new Date(report.completedAt).toISOString(),
    summary: report.summary,
  }));
  
  // Finding lines
  for (const finding of report.findings) {
    lines.push(JSON.stringify({
      type: "finding",
      ...serializeFinding(finding, true),
    }));
  }
  
  // Scan summary lines
  for (const scan of report.scans) {
    lines.push(JSON.stringify({
      type: "scan",
      ...serializeScan(scan, false),
    }));
  }
  
  return lines.join("\n");
}

/**
 * Export findings as SARIF (Static Analysis Results Interchange Format)
 * For integration with code scanning tools
 */
export function generateSarifReport(report: Report): string {
  const sarif = {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: {
        driver: {
          name: "MCP Bug Hunter",
          version: "1.0.0",
          informationUri: "https://github.com/your-org/mcp-bug-hunter",
          rules: generateSarifRules(report.findings),
        },
      },
      results: report.findings.map(f => serializeSarifResult(f)),
      invocations: [{
        executionSuccessful: true,
        startTimeUtc: new Date(report.startedAt).toISOString(),
        endTimeUtc: new Date(report.completedAt).toISOString(),
      }],
    }],
  };
  
  return JSON.stringify(sarif, null, 2);
}

function generateSarifRules(findings: Finding[]): any[] {
  const ruleMap = new Map<string, any>();
  
  for (const finding of findings) {
    const ruleId = `${finding.detector}/${finding.fingerprint.slice(0, 8)}`;
    if (!ruleMap.has(ruleId)) {
      ruleMap.set(ruleId, {
        id: ruleId,
        name: finding.title,
        shortDescription: { text: finding.title },
        fullDescription: { text: finding.description },
        defaultConfiguration: { level: mapSeverityToSarif(finding.severity) },
        help: { text: finding.remediation || finding.description, markdown: finding.remediation || finding.description },
        helpUri: finding.labels.helpUrl,
        properties: {
          detector: finding.detector,
          tags: finding.tags,
        },
      });
    }
  }
  
  return Array.from(ruleMap.values());
}

function serializeSarifResult(finding: Finding): any {
  return {
    ruleId: `${finding.detector}/${finding.fingerprint.slice(0, 8)}`,
    level: mapSeverityToSarif(finding.severity),
    message: { text: finding.title },
    locations: [{
      physicalLocation: {
        artifactLocation: {
          uri: finding.url,
          uriBaseId: "%TARGET%",
        },
        region: finding.evidence.domSelectors?.[0] ? {
          snippet: { text: finding.evidence.domSelectors[0] },
        } : undefined,
      },
    }],
    partialFingerprints: {
      fingerprint: finding.fingerprint,
    },
    properties: {
      detector: finding.detector,
      confidence: finding.confidence,
      tags: finding.tags,
      fingerprint: finding.fingerprint,
      reproSteps: finding.reproSteps,
      impact: finding.impact,
      remediation: finding.remediation,
    },
  };
}

function mapSeverityToSarif(severity: Finding["severity"]): "error" | "warning" | "note" | "none" {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    case "low":
      return "note";
    case "info":
      return "note";
    default:
      return "note";
  }
}