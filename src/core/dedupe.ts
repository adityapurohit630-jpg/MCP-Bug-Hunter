/**
 * Finding Deduplication
 * Groups findings by fingerprint across multiple scans
 */

import type { Finding, ScanResult, Report } from "./types.js";
import { createLogger } from "../utils/logger.js";
import { v4 as uuidv4 } from "uuid";

const logger = createLogger("dedupe");

export interface DedupeOptions {
  enabled: boolean;
  groupByFingerprint: boolean;
}

export interface DedupeResult {
  findings: Finding[];
  groups: Map<string, Finding[]>;
  stats: {
    total: number;
    unique: number;
    duplicates: number;
  };
}

/**
 * Deduplicate findings by fingerprint
 * Keeps the highest severity, highest confidence finding from each group
 */
export function deduplicateFindings(
  findings: Finding[],
  options: DedupeOptions = { enabled: true, groupByFingerprint: true }
): DedupeResult {
  if (!options.enabled || !options.groupByFingerprint) {
    return {
      findings,
      groups: new Map(),
      stats: { total: findings.length, unique: findings.length, duplicates: 0 },
    };
  }
  
  // Group by fingerprint
  const groups = new Map<string, Finding[]>();
  
  for (const finding of findings) {
    const key = finding.fingerprint;
    if (!groups.has(key)) {
      groups.set(key, []);
    }
    groups.get(key)!.push(finding);
  }
  
  // Select best finding from each group
  const deduplicated: Finding[] = [];
  
  for (const [fingerprint, group] of groups) {
    if (group.length === 1) {
      deduplicated.push(group[0]);
    } else {
      // Sort by severity (critical first), then confidence, then recency
      const sorted = group.sort((a, b) => {
        const severityOrder = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
        const confidenceOrder = { confirmed: 5, high: 4, medium: 3, low: 2, "false-positive": 1 };
        
        const severityDiff = severityOrder[b.severity] - severityOrder[a.severity];
        if (severityDiff !== 0) return severityDiff;
        
        const confidenceDiff = confidenceOrder[b.confidence] - confidenceOrder[a.confidence];
        if (confidenceDiff !== 0) return confidenceDiff;
        
        return b.updatedAt - a.updatedAt;
      });
      
      const best = sorted[0];
      
      // Merge occurrence info
      const urls = [...new Set(group.map(f => f.url))];
      const scanIds = [...new Set(group.map(f => f.id))]; // This would be scan IDs in real implementation
      
      deduplicated.push({
        ...best,
        // Add occurrence metadata
        description: best.description + `\n\n**Occurrences:** ${group.length} page(s) affected\n**URLs:**\n${urls.map(u => `- ${u}`).join("\n")}`,
        labels: {
          ...best.labels,
          occurrence_count: String(group.length),
          occurrence_urls: urls.join("; "),
        },
      });
    }
  }
  
  const stats = {
    total: findings.length,
    unique: deduplicated.length,
    duplicates: findings.length - deduplicated.length,
  };
  
  logger.info(`Deduplicated ${stats.total} findings → ${stats.unique} unique (${stats.duplicates} duplicates)`);
  
  return { findings: deduplicated, groups, stats };
}

/**
 * Create a report from scan results with deduplication
 */
export function createReport(
  hackathon: string,
  configHash: string,
  scans: ScanResult[],
  dedupeOptions: DedupeOptions
): Report {
  // Collect all findings
  const allFindings: Finding[] = [];
  for (const scan of scans) {
    allFindings.push(...scan.findings);
  }
  
  // Deduplicate
  const { findings, stats } = deduplicateFindings(allFindings, dedupeOptions);
  
  // Calculate summary
  const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byDetector: Record<string, number> = {};
  const byConfidence: Record<string, number> = { confirmed: 0, high: 0, medium: 0, low: 0, "false-positive": 0 };
  
  for (const finding of findings) {
    bySeverity[finding.severity]++;
    byDetector[finding.detector] = (byDetector[finding.detector] || 0) + 1;
    byConfidence[finding.confidence]++;
  }
  
  const startedAt = scans.length > 0
    ? Math.min(...scans.map(s => s.timestamp))
    : Date.now();
  const completedAt = scans.length > 0
    ? Math.max(...scans.map(s => s.timestamp + s.durationMs))
    : startedAt;
  
  return {
    id: uuidv4(),
    hackathon,
    configHash,
    startedAt,
    completedAt,
    scans,
    findings,
    summary: {
      totalScans: scans.length,
      totalFindings: findings.length,
      bySeverity: bySeverity as Report["summary"]["bySeverity"],
      byDetector,
      byConfidence: byConfidence as Report["summary"]["byConfidence"],
    },
  };
}

/**
 * Filter findings by criteria
 */
export function filterFindings(
  findings: Finding[],
  filters: {
    severity?: Finding["severity"][];
    detector?: string[];
    confidence?: Finding["confidence"][];
    tags?: string[];
    minSeverity?: Finding["severity"];
  }
): Finding[] {
  return findings.filter(f => {
    if (filters.severity && !filters.severity.includes(f.severity)) return false;
    if (filters.detector && !filters.detector.includes(f.detector)) return false;
    if (filters.confidence && !filters.confidence.includes(f.confidence)) return false;
    if (filters.tags && !filters.tags.some(t => f.tags.includes(t))) return false;
    if (filters.minSeverity) {
      const order = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
      if (order[f.severity] < order[filters.minSeverity]) return false;
    }
    return true;
  });
}

/**
 * Sort findings by priority (severity > confidence > recency)
 */
export function sortFindings(findings: Finding[]): Finding[] {
  const severityOrder = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const confidenceOrder = { confirmed: 5, high: 4, medium: 3, low: 2, "false-positive": 1 };
  
  return [...findings].sort((a, b) => {
    const severityDiff = severityOrder[b.severity] - severityOrder[a.severity];
    if (severityDiff !== 0) return severityDiff;
    
    const confidenceDiff = confidenceOrder[b.confidence] - confidenceOrder[a.confidence];
    if (confidenceDiff !== 0) return confidenceDiff;
    
    return b.updatedAt - a.updatedAt;
  });
}