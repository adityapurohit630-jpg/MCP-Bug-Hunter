/**
 * Core type definitions for the MCP Bug Hunter
 * These are the foundation types used across collectors, detectors, and reporters
 */

import type { Page, CDPSession } from "playwright";

// Performance types (from web APIs)
interface PerformanceNavigationTiming extends PerformanceEntry {
  unloadEventStart: number;
  unloadEventEnd: number;
  redirectStart: number;
  redirectEnd: number;
  fetchStart: number;
  domainLookupStart: number;
  domainLookupEnd: number;
  connectStart: number;
  connectEnd: number;
  secureConnectionStart: number;
  requestStart: number;
  responseStart: number;
  responseEnd: number;
  domLoading: number;
  domInteractive: number;
  domContentLoadedEventStart: number;
  domContentLoadedEventEnd: number;
  domComplete: number;
  loadEventStart: number;
  loadEventEnd: number;
  type: NavigationType;
  redirectCount: number;
}

interface PerformancePaintTiming extends PerformanceEntry {
  name: "first-paint" | "first-contentful-paint";
}

interface PerformanceResourceTiming extends PerformanceEntry {
  initiatorType: string;
  nextHopProtocol: string;
  workerStart: number;
  redirectStart: number;
  redirectEnd: number;
  fetchStart: number;
  domainLookupStart: number;
  domainLookupEnd: number;
  connectStart: number;
  connectEnd: number;
  secureConnectionStart: number;
  requestStart: number;
  responseStart: number;
  responseEnd: number;
  transferSize: number;
  encodedBodySize: number;
  decodedBodySize: number;
  serverTiming?: PerformanceServerTiming[];
}

interface PerformanceLongTaskTiming extends PerformanceEntry {
  attribution?: TaskAttributionTiming[];
}

interface PerformanceServerTiming {
  name: string;
  duration?: number;
  description?: string;
}

interface TaskAttributionTiming {
  name: string;
  entryType: string;
  startTime: number;
  duration: number;
}

/**
 * Console log entry from the browser
 */
export interface ConsoleLogEntry {
  type: "log" | "warning" | "error" | "info" | "debug";
  text: string;
  args?: unknown[];
  timestamp: number;
  url: string;
  lineNumber?: number;
  columnNumber?: number;
  stackTrace?: string;
}

/**
 * Network request/response entry
 */
export interface NetworkEntry {
  requestId: string;
  url: string;
  method: string;
  resourceType: string;
  requestHeaders: Record<string, string>;
  responseHeaders?: Record<string, string>;
  statusCode?: number;
  statusText?: string;
  fromCache: boolean;
  timing: {
    requestTime: number;
    proxyStart?: number;
    proxyEnd?: number;
    dnsStart?: number;
    dnsEnd?: number;
    connectStart?: number;
    connectEnd?: number;
    sslStart?: number;
    sslEnd?: number;
    sendStart?: number;
    sendEnd?: number;
    receiveHeadersEnd?: number;
  };
  responseSize?: number;
  requestSize?: number;
  errorText?: string;
  isFailed: boolean;
  timestamp: number;
}

/**
 * Performance metrics from the page
 */
export interface PerformanceMetrics {
  navigationTiming: any;
  paintTiming: any[];
  resources: any[];
  longTasks: any[];
  webVitals: {
    lcp?: number;      // Largest Contentful Paint (ms)
    fid?: number;      // First Input Delay (ms)
    cls?: number;      // Cumulative Layout Shift
    ttfb?: number;     // Time to First Byte (ms)
    fcp?: number;      // First Contentful Paint (ms)
  };
  jsHeapSize?: {
    used: number;
    total: number;
    limit: number;
  };
}

/**
 * DOM snapshot for analysis
 */
export interface DOMSnapshot {
  html: string;
  textContent: string;
  links: Array<{ href: string; text: string; title?: string }>;
  images: Array<{ src: string; alt?: string; width?: number; height?: number }>;
  forms: Array<{
    action: string;
    method: string;
    inputs: Array<{ name: string; type: string; required: boolean }>;
  }>;
  scripts: Array<{ src?: string; inline: boolean; async?: boolean; defer?: boolean }>;
  stylesheets: Array<{ href: string; media?: string }>;
  meta: Record<string, string>;
}

/**
 * Security-related findings from headers and page content
 */
export interface SecurityEvidence {
  headers: Record<string, string>;
  missingHeaders: string[];
  insecureHeaders: Array<{ header: string; value: string; issue: string }>;
  mixedContent: Array<{ url: string; type: "active" | "passive" }>;
  cookies: Array<{
    name: string;
    value: string;
    domain: string;
    path: string;
    secure: boolean;
    httpOnly: boolean;
    sameSite: "Strict" | "Lax" | "None" | undefined;
  }>;
  cspViolations: Array<{ directive: string; blockedUrl: string; scriptSample?: string }>;
}

/**
 * Complete evidence bundle collected from a single page visit
 * This is the input to all detectors - pure data, no browser references
 */
export interface EvidenceBundle {
  metadata: {
    url: string;
    normalizedUrl: string;
    title: string;
    timestamp: number;
    userAgent: string;
    viewport: { width: number; height: number };
    scanId: string;
    visitedUrls?: string[];
  };
  console: ConsoleLogEntry[];
  network: NetworkEntry[];
  performance: PerformanceMetrics;
  dom: DOMSnapshot;
  security: SecurityEvidence;
  screenshot?: Buffer;  // PNG screenshot
  har?: object;         // Full HAR export
}

/**
 * Severity levels (standardized)
 */
export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

/**
 * Confidence level for a finding
 */
export type ConfidenceLevel = "confirmed" | "high" | "medium" | "low" | "false-positive";

/**
 * A single finding from a detector
 */
export interface Finding {
  id: string;                    // UUID
  fingerprint: string;           // Stable hash for deduplication
  detector: string;              // Detector name that produced this
  detectorVersion: string;       // Version of the detector
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  title: string;                 // Short human-readable title
  description: string;           // Detailed description
  url: string;                   // URL where found
  normalizedUrl: string;         // Normalized for grouping
  // Evidence references (indices into EvidenceBundle arrays)
  evidence: {
    consoleIndices?: number[];
    networkIndices?: number[];
    domSelectors?: string[];
    performanceMetrics?: string[];
    securityIssues?: string[];
    screenshot?: boolean;
  };
  // Reproduction steps
  reproSteps: string[];
  // Expected vs actual behavior
  expectedBehavior?: string;
  actualBehavior?: string;
  // Impact assessment
  impact?: string;
  // Remediation guidance
  remediation?: string;
  // Tags for categorization
  tags: string[];
  // Hackathon-specific labels
  labels: Record<string, string>;
  // Metadata
  createdAt: number;
  updatedAt: number;
}

/**
 * Detector interface - all detectors must implement this
 * Detectors are PURE functions: (evidence, config) => Finding[]
 */
export interface DetectorConfig {
  enabled: boolean;
  [key: string]: unknown;
}

// Non-generic detector interface for type compatibility
export interface Detector {
  /** Unique detector name */
  readonly name: string;
  /** Semantic version */
  readonly version: string;
  /** Human-readable description */
  readonly description: string;
  /** Tags for filtering */
  readonly tags: string[];
  /** Supported severity levels */
  readonly severities: readonly SeverityLevel[];
  /** Default configuration */
  readonly defaultConfig: DetectorConfig;
  /** Zod schema for config validation */
  readonly configSchema: import("zod").ZodSchema<any>;
  /** Main detection function - MUST be pure */
  detect(evidence: EvidenceBundle, config: DetectorConfig): Finding[] | Promise<Finding[]>;
}

// Loose config type for registry operations
export type DetectorConfigMap = Record<string, DetectorConfig>;

/**
 * Collection result from a page scan
 */
export interface ScanResult {
  scanId: string;
  url: string;
  normalizedUrl: string;
  timestamp: number;
  durationMs: number;
  evidence: EvidenceBundle;
  findings: Finding[];
  errors: Array<{ phase: string; error: string }>;
}

/**
 * Aggregated report across multiple scans
 */
export interface Report {
  id: string;
  hackathon: string;
  configHash: string;
  startedAt: number;
  completedAt: number;
  scans: ScanResult[];
  findings: Finding[];  // Deduplicated
  summary: {
    totalScans: number;
    totalFindings: number;
    bySeverity: Record<SeverityLevel, number>;
    byDetector: Record<string, number>;
    byConfidence: Record<ConfidenceLevel, number>;
  };
}

/**
 * MCP Tool definitions
 */
export interface ScanPageParams {
  url: string;
  config?: string;  // Hackathon config name
  options?: {
    waitUntil?: "load" | "domcontentloaded" | "networkidle";
    timeoutMs?: number;
    extraHeaders?: Record<string, string>;
  };
}

export interface ScanDomainParams {
  startUrl: string;
  config?: string;
  options?: {
    maxPages?: number;
    maxDepth?: number;
    delayMs?: number;
  };
}

export interface LoadConfigParams {
  configName: string;
}

export interface GenerateReportParams {
  reportId: string;
  format?: "markdown" | "json" | "both";
}

export interface ScanGitHubRepoParams {
  repo: string;
  branch?: string;
  token?: string;
  max_files?: number;
  file_extensions?: string[];
}

export interface ScanLocalPathParams {
  path: string;
  max_files?: number;
  file_extensions?: string[];
}

export interface ListDetectorsParams {
  enabledOnly?: boolean;
  tags?: string[];
}

/**
 * Configuration for a hackathon/bounty
 */
export interface HackathonConfig {
  metadata: {
    name: string;
    version: string;
    description: string;
    hackerone_username?: string;
  };
  browser: {
    default_mode: "launch" | "attach";
    attach_port: number;
    headless: boolean;
    viewport: { width: number; height: number };
    user_data_dir: string | null;
  };
  crawler: {
    max_pages: number;
    max_depth: number;
    delay_ms: number;
    respect_robots_txt: boolean;
    stay_in_scope: boolean;
  };
  scope: {
    allowed_domains: string[];
    excluded_paths: string[];
    required_headers: Record<string, string>;
  };
  severity: {
    levels: SeverityLevel[];
    labels: Record<SeverityLevel, string>;
  };
  detectors: Record<string, DetectorConfig>;
  reporting: {
    format: "markdown" | "json" | "both";
    output_dir: string;
    include_screenshots: boolean;
    include_har: boolean;
    include_console: boolean;
    include_network: boolean;
    template: string;
  };
  dedupe: {
    enabled: boolean;
    group_by_fingerprint: boolean;
  };
  mcp: {
    server_name: string;
    server_version: string;
    max_tool_output_chars: number;
  };
  test_accounts?: {
    consumer?: { user_id: string; email_template: string };
    venue?: { venue_id: string; test_venue_url: string };
  };
  rules_of_engagement?: {
    prohibited: string[];
    allowed: string[];
    submission: {
      one_vuln_per_report: boolean;
      max_words: number;
      require_repro_steps: boolean;
      first_report_wins: boolean;
    };
  };
}