/**
 * MCP Bug Hunter Server
 * Main entry point - stdio transport MCP server
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  ListResourcesRequestSchema,
  ReadResourceRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { v4 as uuidv4 } from "uuid";
import { createLogger, logError } from "./utils/logger.js";
import * as fs from "fs";
import * as path from "path";
import { loadConfig, listConfigs } from "./config/loader.js";
import { detectorRegistry, runDetectors } from "./detectors/index.js";
import { createSession, navigateWithScope, closeSession, isUrlInScope, resolveCrawlerOptions } from "./core/session.js";
import { startEvidenceCapture, sanitizeSensitiveUrl, type EvidenceCapture } from "./core/collector.js";
import { deduplicateFindings, createReport, filterFindings, sortFindings } from "./core/dedupe.js";
import { generateMarkdownReport, generateFindingMarkdown } from "./reporting/markdown.js";
import { generateJsonReport, generateNdjsonReport, generateSarifReport, saveReportToDisk } from "./reporting/index.js";
import type { ScanResult, Finding, EvidenceBundle, Report, ScanGitHubRepoParams, ScanLocalPathParams } from "./core/types.js";
import type { Session } from "./core/session.js";
import type { DetectorConfig } from "./config/schema.js";
import { scanCodeForVulns, codeMatchesToFindings, type GitHubCodeScanConfig } from "./core/github-scanner.js";
import "./detectors/console-errors.js";
import "./detectors/network-failures.js";
import "./detectors/security-headers.js";
import "./detectors/broken-links.js";
import "./detectors/mixed-content.js";
import "./detectors/accessibility.js";
import "./detectors/performance.js";
import "./detectors/active-injection.js";
import "./detectors/open-redirect.js";
import "./detectors/code-analysis.js";

const logger = createLogger("server");
type LoadedHackathonConfig = ReturnType<typeof loadConfig>;

// In-memory storage for reports and evidence
const reportStore = new Map<string, Report>();
const evidenceStore = new Map<string, EvidenceBundle>();
let activeWorkflowCapture: {
  id: string;
  configName: string;
  config: LoadedHackathonConfig;
  session: Session;
  capture: EvidenceCapture;
  startedAt: number;
  visitedUrls: string[];
  onNavigation: (frame: import("playwright").Frame) => void;
} | null = null;

// Server instance
const server = new Server(
  {
    name: "bug-hunter",
    version: "1.0.0",
  },
  {
    capabilities: {
      tools: {},
      resources: {},
    },
  }
);

/**
 * List available tools
 */
server.setRequestHandler(ListToolsRequestSchema, async () => {
  return {
    tools: [
      {
        name: "scan_page",
        description: "Scan a single page for bugs",
        inputSchema: {
          type: "object",
          properties: {
            url: { type: "string", description: "URL to scan" },
            config: { type: "string", description: "Hackathon config name (default: wolt-bounty)" },
            options: {
              type: "object",
              properties: {
                waitUntil: { type: "string", enum: ["load", "domcontentloaded", "networkidle"], default: "domcontentloaded" },
                timeoutMs: { type: "number", default: 30000 },
                extraHeaders: { type: "object", additionalProperties: { type: "string" } },
              },
            },
          },
          required: ["url"],
        },
      },
      {
        name: "scan_domain",
        description: "Crawl and scan multiple pages on a domain",
        inputSchema: {
          type: "object",
          properties: {
            startUrl: { type: "string", description: "Starting URL" },
            config: { type: "string", description: "Hackathon config name" },
            options: {
              type: "object",
              properties: {
                maxPages: { type: "number", default: 50 },
                maxDepth: { type: "number", default: 3 },
                delayMs: { type: "number", default: 1000 },
              },
            },
          },
          required: ["startUrl"],
        },
      },
      {
        name: "load_config",
        description: "Load and validate a hackathon configuration",
        inputSchema: {
          type: "object",
          properties: {
            configName: { type: "string", description: "Config name or path" },
          },
          required: ["configName"],
        },
      },
      {
        name: "generate_report",
        description: "Generate a report from a previous scan",
        inputSchema: {
          type: "object",
          properties: {
            reportId: { type: "string", description: "Report ID from scan" },
            format: { type: "string", enum: ["markdown", "json", "ndjson", "sarif"], default: "markdown" },
          },
          required: ["reportId"],
        },
      },
      {
        name: "list_detectors",
        description: "List all available detectors",
        inputSchema: {
          type: "object",
          properties: {
            enabledOnly: { type: "boolean", default: false },
            tags: { type: "array", items: { type: "string" } },
          },
        },
      },
      {
        name: "list_configs",
        description: "List available hackathon configurations",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "test_selector",
        description: "Test a CSS selector against a page's DOM",
        inputSchema: {
          type: "object",
          properties: {
            url: { type: "string", description: "URL to test" },
            selector: { type: "string", description: "CSS selector" },
            config: { type: "string", description: "Hackathon config name" },
          },
          required: ["url", "selector"],
        },
      },
      {
        name: "start_workflow_capture",
        description: "Start passive evidence capture in a dedicated, authorized Chrome profile. Interact manually in the same tab.",
        inputSchema: {
          type: "object",
          properties: {
            url: { type: "string", description: "In-scope URL to open before manual testing" },
            config: { type: "string", description: "Scope config name (default: wolt-bounty)" },
            attachPort: { type: "number", description: "Chrome remote-debugging port (default: config value)" },
          },
          required: ["url"],
        },
      },
      {
        name: "stop_workflow_capture",
        description: "Stop passive capture, analyze the observed evidence, and create a report.",
        inputSchema: {
          type: "object",
          properties: {
            captureId: { type: "string", description: "ID returned by start_workflow_capture" },
          },
          required: ["captureId"],
        },
      },
      {
        name: "scan_github_repo",
        description: "Scan a GitHub repository for security vulnerabilities in source code",
        inputSchema: {
          type: "object",
          properties: {
            repo: { type: "string", description: "GitHub repo in owner/repo format, e.g. omacom/omarchy" },
            branch: { type: "string", description: "Branch to scan (default: main)" },
            token: { type: "string", description: "GitHub personal access token (optional, for higher rate limits)" },
            max_files: { type: "number", description: "Maximum files to scan (default: 50)" },
            file_extensions: { type: "array", items: { type: "string" }, description: "File extensions to scan" },
          },
          required: ["repo"],
        },
      },
      {
        name: "scan_local_path",
        description: "Scan a local directory for security vulnerabilities in source code files",
        inputSchema: {
          type: "object",
          properties: {
            path: { type: "string", description: "Local directory path to scan" },
            max_files: { type: "number", description: "Maximum files to scan (default: 100)" },
            file_extensions: { type: "array", items: { type: "string" }, description: "File extensions to scan" },
          },
          required: ["path"],
        },
      },
    ],
  };
});

/**
 * Handle tool calls
 */
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  
  try {
    switch (name) {
      case "scan_page":
        return await handleScanPage(args as any);
      case "scan_domain":
        return await handleScanDomain(args as any);
      case "load_config":
        return await handleLoadConfig(args as any);
      case "generate_report":
        return await handleGenerateReport(args as any);
      case "list_detectors":
        return await handleListDetectors(args as any);
      case "list_configs":
        return await handleListConfigs();
      case "test_selector":
        return await handleTestSelector(args as any);
      case "start_workflow_capture":
        return await handleStartWorkflowCapture(args as any);
      case "stop_workflow_capture":
        return await handleStopWorkflowCapture(args as any);
      case "scan_github_repo":
        return await handleScanGitHubRepo(args as any);
      case "scan_local_path":
        return await handleScanLocalPath(args as any);
      default:
        throw new Error(`Unknown tool: ${name}`);
    }
  } catch (error) {
    logError(`Tool ${name} failed`, error);
    return {
      content: [{ type: "text", text: `Error: ${error instanceof Error ? error.message : String(error)}` }],
      isError: true,
    };
  }
});

/**
 * List resources (reports)
 */
server.setRequestHandler(ListResourcesRequestSchema, async () => {
  const resources = [];
  for (const [id, report] of reportStore) {
    resources.push({
      uri: `bug-hunter://report/${id}`,
      name: `Report: ${report.hackathon} (${report.summary.totalFindings} findings)`,
      mimeType: "application/json",
      description: `Scan report from ${new Date(report.startedAt).toISOString()}`,
    });
  }
  return { resources };
});

/**
 * Read a resource
 */
server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
  const { uri } = request.params;
  
  if (uri.startsWith("bug-hunter://report/")) {
    const reportId = uri.replace("bug-hunter://report/", "");
    const report = reportStore.get(reportId);
    if (!report) {
      throw new Error(`Report not found: ${reportId}`);
    }
    return {
      contents: [{
        uri,
        mimeType: "application/json",
        text: generateJsonReport(report, { pretty: true }),
      }],
    };
  }
  
  throw new Error(`Unknown resource: ${uri}`);
});

/**
 * Scan a single page
 */
async function handleScanPage(args: {
  url: string;
  config?: string;
  options?: { waitUntil?: string; timeoutMs?: number; extraHeaders?: Record<string, string> };
}) {
  const { url, config = "wolt-bounty", options = {} } = args;
  
  // Load config
  const hackathonConfig = loadConfig(config);
  
  // Enforce scope
  if (!isUrlInScope(url, hackathonConfig.scope)) {
    return {
      content: [{ type: "text", text: `URL not in allowed scope: ${url}` }],
      isError: true,
    };
  }
  
  logger.info(`Scanning page: ${url}`);
  
  // Create session
  const session = await createSession({
    config: hackathonConfig.browser,
    scope: hackathonConfig.scope,
    crawler: hackathonConfig.crawler,
  });
  
  const startTime = Date.now();
  const scanId = uuidv4();
  
  try {
    const evidenceCapture = await startEvidenceCapture(session.page, session.cdpSession);
    let evidence: EvidenceBundle;
    try {
      const navResult = await navigateWithScope(session, url, hackathonConfig.scope, hackathonConfig.crawler, {
        waitUntil: options.waitUntil as any,
        timeoutMs: options.timeoutMs,
      });

      if (!navResult.success) {
        return {
          content: [{ type: "text", text: `Navigation failed: ${navResult.error || "Navigation failed"}` }],
          isError: true,
        };
      }

      evidence = await evidenceCapture.collect(url, {
        captureScreenshot: hackathonConfig.reporting.include_screenshots,
        captureHar: hackathonConfig.reporting.include_har,
      });
    } finally {
      evidenceCapture.dispose();
    }
    
    // Run detectors
    const enabledDetectors = detectorRegistry.getEnabled(hackathonConfig.detectors as Record<string, DetectorConfig>);
    const findings = await runDetectors(evidence, enabledDetectors, hackathonConfig.detectors as Record<string, DetectorConfig>);
    
    // Store evidence
    evidenceStore.set(scanId, evidence);
    
    // Create scan result
    const scanResult: ScanResult = {
      scanId,
      url: evidence.metadata.url,
      normalizedUrl: evidence.metadata.normalizedUrl,
      timestamp: startTime,
      durationMs: Date.now() - startTime,
      evidence,
      findings,
      errors: [],
    };
    
    // Create report
    const report = createReport(hackathonConfig.metadata.name, config, [scanResult], {
      enabled: hackathonConfig.dedupe.enabled,
      groupByFingerprint: hackathonConfig.dedupe.group_by_fingerprint,
    });
    reportStore.set(report.id, report);
    saveReportToDisk(report);
    
    // Generate summary
    const summary = `${scanResult.findings.length} candidate findings (${scanResult.evidence.console.length} console, ${scanResult.evidence.network.length} network)`;
    
    return {
      content: [
        {
          type: "text",
          text: `Scan complete: ${summary}\nReport ID: ${report.id}\nDuration: ${scanResult.durationMs}ms`,
        },
        {
          type: "text",
          text: `Findings by severity: ${JSON.stringify(report.summary.bySeverity, null, 2)}\nDetector matches are candidates and require manual verification.`,
        },
      ],
    };
  } finally {
    await closeSession(session);
  }
}

/**
 * Scan a domain (crawl)
 */
async function handleScanDomain(args: {
  startUrl: string;
  config?: string;
  options?: { maxPages?: number; maxDepth?: number; delayMs?: number };
}) {
  const { startUrl, config = "wolt-bounty", options = {} } = args;
  
  const hackathonConfig = loadConfig(config);
  
  if (!isUrlInScope(startUrl, hackathonConfig.scope)) {
    return {
      content: [{ type: "text", text: `Start URL not in allowed scope: ${startUrl}` }],
      isError: true,
    };
  }
  
  const { maxPages, maxDepth, delayMs } = resolveCrawlerOptions(hackathonConfig.crawler, options);
  
  logger.info(`Crawling domain: ${startUrl} (max ${maxPages} pages, depth ${maxDepth})`);
  
  const session = await createSession({
    config: hackathonConfig.browser,
    scope: hackathonConfig.scope,
    crawler: hackathonConfig.crawler,
  });
  
  const startTime = Date.now();
  const scanResults: ScanResult[] = [];
  const visited = new Set<string>();
  const queue: Array<{ url: string; depth: number }> = [{ url: startUrl, depth: 0 }];
  const errors: Array<{ phase: string; error: string }> = [];
  
  try {
    while (queue.length > 0 && scanResults.length < maxPages) {
      const { url, depth } = queue.shift()!;
      
      if (visited.has(url)) continue;
      if (depth > maxDepth) continue;
      if (!isUrlInScope(url, hackathonConfig.scope)) continue;
      
      visited.add(url);
      logger.info(`Crawling (${scanResults.length + 1}/${maxPages}): ${url}`);
      const pageStartTime = Date.now();
      
      try {
        const evidenceCapture = await startEvidenceCapture(session.page, session.cdpSession);
        let evidence: EvidenceBundle;
        try {
          const navResult = await navigateWithScope(session, url, hackathonConfig.scope, hackathonConfig.crawler, {
            waitUntil: "domcontentloaded",
            timeoutMs: 30000,
          });

          if (!navResult.success) {
            errors.push({ phase: `navigation:${url}`, error: navResult.error || "Navigation failed" });
            continue;
          }

          evidence = await evidenceCapture.collect(url, {
            captureScreenshot: hackathonConfig.reporting.include_screenshots,
            captureHar: hackathonConfig.reporting.include_har,
          });
        } finally {
          evidenceCapture.dispose();
        }
        
        // Run detectors
        const enabledDetectors = detectorRegistry.getEnabled(hackathonConfig.detectors as Record<string, DetectorConfig>);
        const findings = await runDetectors(evidence, enabledDetectors, hackathonConfig.detectors as Record<string, DetectorConfig>);
        
        const scanId = uuidv4();
        evidenceStore.set(scanId, evidence);
        
        const scanResult: ScanResult = {
          scanId,
          url: evidence.metadata.url,
          normalizedUrl: evidence.metadata.normalizedUrl,
          timestamp: pageStartTime,
          durationMs: Date.now() - pageStartTime,
          evidence,
          findings,
          errors: [],
        };
        
        scanResults.push(scanResult);
        
        // Extract links for crawling
        if (depth < maxDepth) {
          for (const link of evidence.dom.links) {
            try {
              const linkUrl = new URL(link.href, url).toString();
              if (!visited.has(linkUrl) && isUrlInScope(linkUrl, hackathonConfig.scope)) {
                queue.push({ url: linkUrl, depth: depth + 1 });
              }
            } catch {}
          }
        }
        
        // Delay between requests
        if (delayMs > 0 && queue.length > 0) {
          await new Promise(r => setTimeout(r, delayMs));
        }
      } catch (error) {
        errors.push({ phase: `scan:${url}`, error: error instanceof Error ? error.message : String(error) });
      }
    }
    
    // Create aggregated report
    const report = createReport(hackathonConfig.metadata.name, config, scanResults, {
      enabled: hackathonConfig.dedupe.enabled,
      groupByFingerprint: hackathonConfig.dedupe.group_by_fingerprint,
    });
    reportStore.set(report.id, report);
    saveReportToDisk(report);
    
    return {
      content: [
        {
          type: "text",
          text: `Crawl complete: ${scanResults.length} pages scanned, ${report.summary.totalFindings} unique findings\nReport ID: ${report.id}`,
        },
        {
          type: "text",
            text: `Findings by severity: ${JSON.stringify(report.summary.bySeverity, null, 2)}\nDetector matches are candidates and require manual verification.`,
        },
      ],
    };
  } finally {
    await closeSession(session);
  }
}

/**
 * Load and validate config
 */
async function handleLoadConfig(args: { configName: string }) {
  const config = loadConfig(args.configName);
  return {
    content: [{
      type: "text",
      text: `Config loaded: ${config.metadata.name} v${config.metadata.version}\n${JSON.stringify(config, null, 2)}`,
    }],
  };
}

/**
 * Generate report from scan
 */
async function handleGenerateReport(args: { reportId: string; format?: "markdown" | "json" | "ndjson" | "sarif" }) {
  const { reportId, format = "markdown" } = args;
  
  const report = reportStore.get(reportId);
  if (!report) {
    return {
      content: [{ type: "text", text: `Report not found: ${reportId}` }],
      isError: true,
    };
  }
  
  let output: string;
  switch (format) {
    case "markdown":
      output = generateMarkdownReport(report);
      break;
    case "json":
      output = generateJsonReport(report, { pretty: true });
      break;
    case "ndjson":
      output = generateNdjsonReport(report);
      break;
    case "sarif":
      output = generateSarifReport(report);
      break;
    default:
      output = generateMarkdownReport(report);
  }
  
  return {
    content: [{ type: "text", text: output }],
  };
}

/**
 * List detectors
 */
async function handleListDetectors(args: { enabledOnly?: boolean; tags?: string[] }) {
  const detectors = detectorRegistry.getAll();
  
  let filtered = detectors;
  if (args.enabledOnly) {
    // Would need config to check enabled status
  }
  if (args.tags && args.tags.length > 0) {
    filtered = filtered.filter(d => args.tags!.some(t => d.tags.includes(t)));
  }
  
  return {
    content: [{
      type: "text",
      text: filtered.map(d => `${d.name} v${d.version} - ${d.description} [${d.tags.join(", ")}]`).join("\n"),
    }],
  };
}

/**
 * List configs
 */
async function handleListConfigs() {
  const configs = listConfigs();
  return {
    content: [{
      type: "text",
      text: `Available configs:\n${configs.map(c => `- ${c}`).join("\n")}`,
    }],
  };
}

/**
 * Test a CSS selector
 */
async function handleTestSelector(args: { url: string; selector: string; config?: string }) {
  const { url, selector, config = "wolt-bounty" } = args;
  
  const hackathonConfig = loadConfig(config);
  
  if (!isUrlInScope(url, hackathonConfig.scope)) {
    return {
      content: [{ type: "text", text: `URL not in allowed scope: ${url}` }],
      isError: true,
    };
  }
  
  const session = await createSession({
    config: hackathonConfig.browser,
    scope: hackathonConfig.scope,
    crawler: hackathonConfig.crawler,
  });
  
  try {
    const navResult = await navigateWithScope(session, url, hackathonConfig.scope);
    if (!navResult.success) {
      return {
        content: [{ type: "text", text: `Navigation failed: ${navResult.error || "Unknown error"}` }],
        isError: true,
      };
    }
    
    const results = await session.page.evaluate((sel: string) => {
      const elements = document.querySelectorAll(sel);
      return Array.from(elements).map((el: Element) => ({
        tag: el.tagName,
        id: el.id,
        class: el.className,
        text: el.textContent?.slice(0, 200),
        html: el.outerHTML.slice(0, 500),
      }));
    }, selector);
    
    return {
      content: [{
        type: "text",
        text: `Selector: ${selector}\nMatches: ${results.length}\n\n${JSON.stringify(results, null, 2)}`,
      }],
    };
  } finally {
    await closeSession(session);
  }
}

async function handleStartWorkflowCapture(args: { url: string; config?: string; attachPort?: number }) {
  if (activeWorkflowCapture) {
    return {
      content: [{ type: "text", text: `Workflow capture already active: ${activeWorkflowCapture.id}` }],
      isError: true,
    };
  }

  const { url, config: configName = "wolt-bounty", attachPort } = args;
  const hackathonConfig = loadConfig(configName);
  if (!isUrlInScope(url, hackathonConfig.scope)) {
    return {
      content: [{ type: "text", text: `URL not in allowed scope: ${url}` }],
      isError: true,
    };
  }

  const session = await createSession({
    config: { ...hackathonConfig.browser, default_mode: "attach" },
    scope: hackathonConfig.scope,
    crawler: hackathonConfig.crawler,
    attachPort,
  });

  let capture: EvidenceCapture | undefined;
  try {
    capture = await startEvidenceCapture(session.page, session.cdpSession);
    const navigation = await navigateWithScope(session, url, hackathonConfig.scope);
    if (!navigation.success) {
      throw new Error(`Workflow start navigation failed: ${navigation.error || "Unknown error"}`);
    }

    const visitedUrls = [sanitizeSensitiveUrl(session.page.url())];
    const onNavigation = (frame: import("playwright").Frame) => {
      if (frame !== session.page.mainFrame() || !isUrlInScope(frame.url(), hackathonConfig.scope)) return;
      const observedUrl = sanitizeSensitiveUrl(frame.url());
      if (visitedUrls[visitedUrls.length - 1] !== observedUrl) visitedUrls.push(observedUrl);
    };
    session.page.on("framenavigated", onNavigation);

    const captureId = uuidv4();
    activeWorkflowCapture = {
      id: captureId,
      configName,
      config: hackathonConfig,
      session,
      capture,
      startedAt: Date.now(),
      visitedUrls,
      onNavigation,
    };

    return {
      content: [{
        type: "text",
        text: `Manual workflow capture started.\nCapture ID: ${captureId}\nUse the dedicated Chrome profile only. Perform the authorized workflow manually in the same tab, then call stop_workflow_capture with this capture ID. Out-of-scope main-frame navigation is blocked. Auth headers and cookie values are redacted; screenshots are disabled for this capture.`,
      }],
    };
  } catch (error) {
    capture?.dispose();
    await closeSession(session);
    throw error;
  }
}

async function handleStopWorkflowCapture(args: { captureId: string }) {
  const workflow = activeWorkflowCapture;
  if (!workflow || workflow.id !== args.captureId) {
    return {
      content: [{ type: "text", text: `No active workflow capture matches ID: ${args.captureId}` }],
      isError: true,
    };
  }

  try {
    const evidence = await workflow.capture.collect(workflow.session.page.url(), {
      captureScreenshot: false,
      captureHar: false,
    });
    evidence.metadata.visitedUrls = workflow.visitedUrls;

    const enabledDetectors = detectorRegistry.getEnabled(workflow.config.detectors as Record<string, DetectorConfig>);
    const findings = await runDetectors(evidence, enabledDetectors, workflow.config.detectors as Record<string, DetectorConfig>);
    const scanId = uuidv4();
    evidenceStore.set(scanId, evidence);

    const scanResult: ScanResult = {
      scanId,
      url: evidence.metadata.url,
      normalizedUrl: evidence.metadata.normalizedUrl,
      timestamp: workflow.startedAt,
      durationMs: Date.now() - workflow.startedAt,
      evidence,
      findings,
      errors: [],
    };
    const report = createReport(workflow.config.metadata.name, workflow.configName, [scanResult], {
      enabled: workflow.config.dedupe.enabled,
      groupByFingerprint: workflow.config.dedupe.group_by_fingerprint,
    });
    reportStore.set(report.id, report);

    return {
      content: [{
        type: "text",
        text: `Workflow capture complete: ${workflow.visitedUrls.length} in-scope page state(s), ${report.summary.totalFindings} unique candidate findings.\nReport ID: ${report.id}\nManually verify every candidate before reporting.`,
      }],
    };
  } finally {
    activeWorkflowCapture = null;
    workflow.session.page.off("framenavigated", workflow.onNavigation);
    workflow.capture.dispose();
    await closeSession(workflow.session);
  }
}

/**
 * Scan a GitHub repository for security vulnerabilities
 */
async function handleScanGitHubRepo(args: ScanGitHubRepoParams) {
  const { repo, branch = "main", token, max_files = 50, file_extensions } = args;

  const headers: Record<string, string> = {
    Accept: "application/vnd.github.v3+json",
    "User-Agent": "MCP-Bug-Hunter",
  };
  if (token) headers.Authorization = `token ${token}`;

  try {
    // Get the repository tree recursively
    const treeUrl = `https://api.github.com/repos/${repo}/git/trees/${branch}?recursive=1`;
    const treeResp = await fetch(treeUrl, { headers });

    if (!treeResp.ok) {
      const errorText = await treeResp.text();
      return {
        content: [{ type: "text", text: `GitHub API error: ${treeResp.status} ${errorText}` }],
        isError: true,
      };
    }

    const treeData = await treeResp.json();
    const blobs = treeData.tree?.filter((item: any) => item.type === "blob") || [];

    // Filter by file extensions
    const targetFiles = blobs.filter((item: any) => {
      const ext = item.path.substring(item.path.lastIndexOf("."));
      return file_extensions?.includes(ext) || true;
    }).slice(0, max_files);

    const allFindings: Finding[] = [];
    const scannedFiles: string[] = [];

    for (const file of targetFiles) {
      try {
        const fileResp = await fetch(file.url, { headers });
        if (!fileResp.ok) continue;

        const fileData = await fileResp.json();
        const content = Buffer.from(fileData.content, "base64").toString("utf-8");

        const matches = scanCodeForVulns(content, file.path);
        const fileFindings = codeMatchesToFindings(matches, file.path, repo, branch);
        allFindings.push(...fileFindings);
        scannedFiles.push(file.path);
      } catch {
        continue;
      }
    }

    // Create a report
    const reportId = uuidv4();
    const scanResult: ScanResult = {
      scanId: reportId,
      url: `https://github.com/${repo}`,
      normalizedUrl: `https://github.com/${repo}`,
      timestamp: Date.now(),
      durationMs: 0,
      evidence: {
        metadata: {
          url: `https://github.com/${repo}`,
          normalizedUrl: `https://github.com/${repo}`,
          title: `GitHub Code Scan: ${repo}`,
          timestamp: Date.now(),
          userAgent: "MCP-Bug-Hunter",
          viewport: { width: 1280, height: 720 },
          scanId: reportId,
        },
        console: [],
        network: [],
        performance: { navigationTiming: {}, paintTiming: [], resources: [], longTasks: [], webVitals: {} },
        dom: { html: "", textContent: "", links: [], images: [], forms: [], scripts: [], stylesheets: [], meta: {} },
        security: { headers: {}, missingHeaders: [], insecureHeaders: [], mixedContent: [], cookies: [], cspViolations: [] },
      },
      findings: allFindings,
      errors: [],
    };

    const report = createReport("github-code-scan", repo, [scanResult], {
      enabled: true,
      groupByFingerprint: true,
    });
    reportStore.set(report.id, report);
    saveReportToDisk(report);

    const bySeverity: Record<string, number> = {};
    for (const f of allFindings) {
      bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    }

    return {
      content: [
        {
          type: "text",
          text: `GitHub code scan complete: ${repo}@${branch}\nScanned ${scannedFiles.length} files, found ${allFindings.length} candidate findings\nReport ID: ${report.id}\n\nFindings by severity:\n${JSON.stringify(bySeverity, null, 2)}\n\nAll findings are candidates requiring manual verification and working proof of concept before submission.`,
        },
      ],
    };
  } catch (error) {
    return {
      content: [{ type: "text", text: `Error scanning GitHub repo: ${error instanceof Error ? error.message : String(error)}` }],
      isError: true,
    };
  }
}

/**
 * Scan a local directory for security vulnerabilities
 */
async function handleScanLocalPath(args: ScanLocalPathParams) {
  const { path: scanPath, max_files = 100, file_extensions } = args;

  const targetExtensions = file_extensions || [".js", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb", ".go", ".java", ".cs", ".html", ".css", ".json", ".yaml", ".yml", ".xml", ".txt", ".md", ".c", ".cpp", ".h", ".hpp", ".rs", ".swift", ".kt", ".scala", ".sh", ".sql", ".tf", ".dockerfile", ".config", ".ini", ".env", ".example", ".sample", ".config.js", ".config.ts", ".config.mjs"];

  const skippedDirs = new Set(["node_modules", ".git", "dist", "build", "out", ".next", "coverage", ".vscode", ".idea", "__pycache__", ".venv", "venv", "env", ".env"]);

  function collectFiles(dir: string): string[] {
    let results: string[] = [];
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return results;
    }

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (skippedDirs.has(entry.name)) continue;
        results = results.concat(collectFiles(fullPath));
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name);
        if (targetExtensions.includes(ext) || targetExtensions.includes("*")) {
          results.push(fullPath);
        }
      }
    }
    return results;
  }

  const allFiles = collectFiles(scanPath).slice(0, max_files);
  const allFindings: Finding[] = [];
  const scannedFiles: string[] = [];

  for (const filePath of allFiles) {
    try {
      const content = fs.readFileSync(filePath, "utf-8");
      const relPath = path.relative(scanPath, filePath);
      const matches = scanCodeForVulns(content, relPath);
      const fileFindings = codeMatchesToFindings(matches, relPath, "local", "local");
      allFindings.push(...fileFindings);
      scannedFiles.push(relPath);
    } catch {
      continue;
    }
  }

  // Create a report
  const reportId = uuidv4();
  const scanResult: ScanResult = {
    scanId: reportId,
    url: `file://${scanPath}`,
    normalizedUrl: `file://${scanPath}`,
    timestamp: Date.now(),
    durationMs: 0,
    evidence: {
      metadata: {
        url: `file://${scanPath}`,
        normalizedUrl: `file://${scanPath}`,
        title: `Local Code Scan: ${scanPath}`,
        timestamp: Date.now(),
        userAgent: "MCP-Bug-Hunter",
        viewport: { width: 1280, height: 720 },
        scanId: reportId,
      },
      console: [],
      network: [],
      performance: { navigationTiming: {}, paintTiming: [], resources: [], longTasks: [], webVitals: {} },
      dom: { html: "", textContent: "", links: [], images: [], forms: [], scripts: [], stylesheets: [], meta: {} },
      security: { headers: {}, missingHeaders: [], insecureHeaders: [], mixedContent: [], cookies: [], cspViolations: [] },
    },
    findings: allFindings,
    errors: [],
  };

  const report = createReport("local-code-scan", scanPath, [scanResult], {
    enabled: true,
    groupByFingerprint: true,
  });
  reportStore.set(report.id, report);
  saveReportToDisk(report);

  const bySeverity: Record<string, number> = {};
  for (const f of allFindings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
  }

  return {
    content: [
      {
        type: "text",
        text: `Local code scan complete: ${scanPath}\nScanned ${scannedFiles.length} files, found ${allFindings.length} candidate findings\nReport ID: ${report.id}\n\nFindings by severity:\n${JSON.stringify(bySeverity, null, 2)}\n\nAll findings are candidates requiring manual verification and working proof of concept before submission.`,
      },
    ],
  };
}

/**
 * Start the server
 */
async function main() {
  // Log to stderr only (never stdout for MCP)
  logger.info("Starting MCP Bug Hunter Server...");
  
  const transport = new StdioServerTransport();
  await server.connect(transport);
  
  logger.info("MCP Bug Hunter Server running on stdio");
}

main().catch((error) => {
  logger.fatal("Server failed:", error);
  process.exit(1);
});