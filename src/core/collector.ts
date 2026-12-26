/**
 * Evidence Collector - gathers all observable data from a page visit
 * Produces an EvidenceBundle that detectors consume
 */

import { Page, CDPSession } from "playwright";
import type { EvidenceBundle, ConsoleLogEntry, NetworkEntry, PerformanceMetrics, DOMSnapshot, SecurityEvidence } from "./types.js";
import { v4 as uuidv4 } from "uuid";
import { createLogger, logError } from "../utils/logger.js";

const logger = createLogger("collector");

interface CollectorState {
  consoleLogs: ConsoleLogEntry[];
  networkEntries: NetworkEntry[];
  performanceMetrics: PerformanceMetrics | null;
  domSnapshot: DOMSnapshot | null;
  securityEvidence: SecurityEvidence | null;
  screenshot: Buffer | null;
  har: object | null;
  cspViolations: Array<{ directive: string; blockedUrl: string; scriptSample?: string }>;
}

/**
 * Start listening before navigation so the initial page-load events are retained.
 */
export interface EvidenceCapture {
  collect(url: string, options?: { captureScreenshot?: boolean; captureHar?: boolean }): Promise<EvidenceBundle>;
  dispose(): void;
}

export async function startEvidenceCapture(page: Page, cdpSession: CDPSession): Promise<EvidenceCapture> {
  const state: CollectorState = {
    consoleLogs: [],
    networkEntries: [],
    performanceMetrics: null,
    domSnapshot: null,
    securityEvidence: null,
    screenshot: null,
    har: null,
    cspViolations: [],
  };
  const cleanupListeners = await setupCdpListeners(cdpSession, state);
  let disposed = false;

  return {
    collect: (url, options = {}) => collectEvidenceFromState(page, state, url, options),
    dispose: () => {
      if (disposed) return;
      disposed = true;
      cleanupListeners();
    },
  };
}

/**
 * Collect evidence from an already-loaded page.
 */
export async function collectEvidence(
  page: Page,
  cdpSession: CDPSession,
  url: string,
  options: { captureScreenshot?: boolean; captureHar?: boolean } = {}
): Promise<EvidenceBundle> {
  const capture = await startEvidenceCapture(page, cdpSession);
  try {
    return await capture.collect(url, options);
  } finally {
    capture.dispose();
  }
}

async function collectEvidenceFromState(
  page: Page,
  state: CollectorState,
  url: string,
  options: { captureScreenshot?: boolean; captureHar?: boolean }
): Promise<EvidenceBundle> {
  const { captureScreenshot = true, captureHar = true } = options;
  const scanId = uuidv4();
  const startTime = Date.now();
  logger.debug(`Starting evidence collection for ${url} (scanId: ${scanId})`);
  
  // Collect all evidence in parallel where possible
  await Promise.all([
    collectPerformanceMetrics(page, state),
    collectDOMSnapshot(page, state),
    collectSecurityEvidence(page, state),
    captureScreenshot && captureScreenshotFn(page, state),
    captureHar && captureHarFile(page, state),
  ]);
  
  // Build evidence bundle
  const evidence: EvidenceBundle = {
    metadata: {
      url: sanitizeSensitiveUrl(page.url() || url),
      normalizedUrl: normalizeUrl(sanitizeSensitiveUrl(page.url() || url)),
      title: await page.title(),
      timestamp: startTime,
      userAgent: await page.evaluate(() => navigator.userAgent),
      viewport: page.viewportSize() || { width: 1280, height: 720 },
      scanId,
    },
    console: state.consoleLogs,
    network: state.networkEntries,
    performance: state.performanceMetrics!,
    dom: state.domSnapshot!,
    security: state.securityEvidence!,
    screenshot: state.screenshot || undefined,
    har: state.har || undefined,
  };
  
  logger.debug(`Collected evidence: ${state.consoleLogs.length} console, ${state.networkEntries.length} network, ${state.domSnapshot?.links.length || 0} links`);
  
  return evidence;
}

/**
 * Set up CDP listeners for low-level data
 */
async function setupCdpListeners(cdpSession: CDPSession, state: CollectorState): Promise<() => void> {
  // Enable required domains
  await cdpSession.send("Console.enable");
  await cdpSession.send("Network.enable");
  await cdpSession.send("Page.enable");
  await cdpSession.send("Runtime.enable");
  await cdpSession.send("Security.enable");

  // Console messages - use the event API
  const onConsoleMessage = (params: any) => {
    const msg = params.message || params;
    const consoleType = msg.type || msg.level || "log";
    const entry: ConsoleLogEntry = {
      type: consoleType as ConsoleLogEntry["type"],
      text: msg.text,
      args: msg.args?.map((a: any) => a.value),
      timestamp: Date.now(),
      url: msg.url || "",
      lineNumber: msg.line,
      columnNumber: msg.column,
      stackTrace: msg.stackTrace?.map((f: any) => `${f.functionName}@${f.url}:${f.lineNumber}:${f.columnNumber}`).join("\n"),
    };
    state.consoleLogs.push(entry);
  };
  cdpSession.on("Console.messageAdded", onConsoleMessage);
  
  // Network events
  const onRequestWillBeSent = (params: any) => {
    const request = params.request;
    const previousEntry = [...state.networkEntries].reverse().find(e => e.requestId === params.requestId);
    if (previousEntry && params.redirectResponse) {
      previousEntry.responseHeaders = sanitizeHeaders(params.redirectResponse.headers);
      previousEntry.statusCode = params.redirectResponse.status;
      previousEntry.statusText = params.redirectResponse.statusText;
    }

    const entry: NetworkEntry = {
      requestId: params.requestId,
      url: sanitizeSensitiveUrl(request.url),
      method: request.method,
      resourceType: params.type || "other",
      requestHeaders: sanitizeHeaders(request.headers),
      fromCache: false,
      timing: {
        requestTime: params.timestamp * 1000,
        proxyStart: request.proxyStart,
        proxyEnd: request.proxyEnd,
        dnsStart: request.dnsStart,
        dnsEnd: request.dnsEnd,
        connectStart: request.connectStart,
        connectEnd: request.connectEnd,
        sslStart: request.sslStart,
        sslEnd: request.sslEnd,
        sendStart: request.sendStart,
        sendEnd: request.sendEnd,
        receiveHeadersEnd: request.receiveHeadersEnd,
      },
      requestSize: request.encodedDataLength,
      isFailed: false,
      timestamp: Date.now(),
    };
    state.networkEntries.push(entry);
  };
  cdpSession.on("Network.requestWillBeSent", onRequestWillBeSent);
  
  const onResponseReceived = (params: any) => {
    const entry = [...state.networkEntries].reverse().find(e => e.requestId === params.requestId);
    if (entry) {
      entry.responseHeaders = sanitizeHeaders(params.response.headers);
      entry.statusCode = params.response.status;
      entry.statusText = params.response.statusText;
      entry.fromCache = params.response.fromDiskCache || params.response.fromMemoryCache;
      entry.responseSize = params.response.encodedDataLength;
    }
  };
  cdpSession.on("Network.responseReceived", onResponseReceived);
  
  const onLoadingFailed = (params: any) => {
    const entry = [...state.networkEntries].reverse().find(e => e.requestId === params.requestId);
    if (entry) {
      entry.isFailed = true;
      entry.errorText = params.errorText;
    }
  };
  cdpSession.on("Network.loadingFailed", onLoadingFailed);
  
  const onCdpEvent = (event: { method: string; params?: object }) => {
    if (event.method !== "Security.contentSecurityPolicyViolation") return;
    const params = event.params as {
      effectiveDirective?: string;
      blockedURL?: string;
      scriptSample?: string;
    } | undefined;
    state.cspViolations.push({
      directive: params?.effectiveDirective || "",
      blockedUrl: params?.blockedURL || "",
      scriptSample: params?.scriptSample || undefined,
    });
  };
  cdpSession.on("event", onCdpEvent);

  return () => {
    cdpSession.off("Console.messageAdded", onConsoleMessage);
    cdpSession.off("Network.requestWillBeSent", onRequestWillBeSent);
    cdpSession.off("Network.responseReceived", onResponseReceived);
    cdpSession.off("Network.loadingFailed", onLoadingFailed);
    cdpSession.off("event", onCdpEvent);
  };
}

export function sanitizeHeaders(headers: Record<string, unknown> | undefined): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers || {}).map(([name, value]) => {
      const normalizedName = name.toLowerCase();
      const isSensitive = /(authorization|auth|cookie|secret|token|password|session|api[-_]?key)/i.test(normalizedName);
      return [normalizedName, isSensitive ? "[REDACTED]" : String(value)];
    })
  );
}

export function sanitizeSensitiveUrl(url: string): string {
  try {
    const parsed = new URL(url);
    for (const key of parsed.searchParams.keys()) {
      if (/(token|secret|password|session|auth|api[-_]?key|code)/i.test(key)) {
        parsed.searchParams.set(key, "[REDACTED]");
      }
    }
    return parsed.toString();
  } catch {
    return url;
  }
}

/**
 * Collect performance metrics
 */
async function collectPerformanceMetrics(page: Page, state: CollectorState): Promise<void> {
  const metrics = await page.evaluate(() => {
    const nav = performance.getEntriesByType("navigation")[0] as any;
    const paint = performance.getEntriesByType("paint");
    const resources = performance.getEntriesByType("resource") as any[];
    const longTasks = performance.getEntriesByType("longtask") as any[];
    
    // Calculate Web Vitals
    let lcp = 0, fid = 0, cls = 0, ttfb = 0, fcp = 0;
    
    // LCP
    const lcpEntries = performance.getEntriesByType("largest-contentful-paint");
    if (lcpEntries.length > 0) {
      lcp = lcpEntries[lcpEntries.length - 1].startTime;
    }
    
    // FID
    const fidEntries = performance.getEntriesByType("first-input");
    if (fidEntries.length > 0) {
      fid = (fidEntries[0] as any).processingStart - fidEntries[0].startTime;
    }
    
    // CLS
    let clsValue = 0;
    let clsEntries = performance.getEntriesByType("layout-shift");
    for (const entry of clsEntries as any[]) {
      if (!entry.hadRecentInput) {
        clsValue += entry.value;
      }
    }
    cls = clsValue;
    
    // TTFB
    if (nav) {
      ttfb = nav.responseStart - nav.requestStart;
    }
    
    // FCP
    const fcpEntry = paint.find((p: any) => p.name === "first-contentful-paint");
    if (fcpEntry) fcp = fcpEntry.startTime;
    
    // JS heap
    const memory = (performance as any).memory;
    let jsHeapSize;
    if (memory) {
      jsHeapSize = {
        used: memory.usedJSHeapSize,
        total: memory.totalJSHeapSize,
        limit: memory.jsHeapSizeLimit,
      };
    }
    
    return {
      navigationTiming: nav ? {
        name: nav.name,
        entryType: nav.entryType,
        startTime: nav.startTime,
        duration: nav.duration,
        unloadEventStart: nav.unloadEventStart,
        unloadEventEnd: nav.unloadEventEnd,
        redirectStart: nav.redirectStart,
        redirectEnd: nav.redirectEnd,
        fetchStart: nav.fetchStart,
        domainLookupStart: nav.domainLookupStart,
        domainLookupEnd: nav.domainLookupEnd,
        connectStart: nav.connectStart,
        connectEnd: nav.connectEnd,
        secureConnectionStart: nav.secureConnectionStart,
        requestStart: nav.requestStart,
        responseStart: nav.responseStart,
        responseEnd: nav.responseEnd,
        domLoading: nav.domLoading,
        domInteractive: nav.domInteractive,
        domContentLoadedEventStart: nav.domContentLoadedEventStart,
        domContentLoadedEventEnd: nav.domContentLoadedEventEnd,
        domComplete: nav.domComplete,
        loadEventStart: nav.loadEventStart,
        loadEventEnd: nav.loadEventEnd,
        type: nav.type,
        redirectCount: nav.redirectCount,
      } : null,
      paintTiming: paint.map((p: any) => ({ name: p.name, startTime: p.startTime, duration: p.duration })),
      resources: resources.map((r: any) => ({
        name: r.name,
        entryType: r.entryType,
        startTime: r.startTime,
        duration: r.duration,
        initiatorType: r.initiatorType,
        nextHopProtocol: r.nextHopProtocol,
        workerStart: r.workerStart,
        redirectStart: r.redirectStart,
        redirectEnd: r.redirectEnd,
        fetchStart: r.fetchStart,
        domainLookupStart: r.domainLookupStart,
        domainLookupEnd: r.domainLookupEnd,
        connectStart: r.connectStart,
        connectEnd: r.connectEnd,
        secureConnectionStart: r.secureConnectionStart,
        requestStart: r.requestStart,
        responseStart: r.responseStart,
        responseEnd: r.responseEnd,
        transferSize: r.transferSize,
        encodedBodySize: r.encodedBodySize,
        decodedBodySize: r.decodedBodySize,
        serverTiming: r.serverTiming?.map((s: any) => ({ name: s.name, duration: s.duration, description: s.description })),
      })),
      longTasks: longTasks.map((t: any) => ({
        name: t.name,
        entryType: t.entryType,
        startTime: t.startTime,
        duration: t.duration,
        attribution: t.attribution?.map((a: any) => ({ name: a.name, entryType: a.entryType, startTime: a.startTime, duration: a.duration })),
      })),
      webVitals: { lcp, fid, cls, ttfb, fcp },
      jsHeapSize,
    };
  });
  
  state.performanceMetrics = metrics;
}

/**
 * Collect DOM snapshot
 */
async function collectDOMSnapshot(page: Page, state: CollectorState): Promise<void> {
  const snapshot = await page.evaluate(() => {
    const links = Array.from(document.querySelectorAll("a[href]")).map(a => ({
      href: a.getAttribute("href") || "",
      text: a.textContent?.trim() || "",
      title: a.getAttribute("title") || undefined,
    }));
    
    const images = Array.from(document.querySelectorAll("img[src]")).map(img => {
      const htmlImg = img as HTMLImageElement;
      return {
        src: img.getAttribute("src") || "",
        alt: img.getAttribute("alt") || undefined,
        width: htmlImg.naturalWidth || htmlImg.width || undefined,
        height: htmlImg.naturalHeight || htmlImg.height || undefined,
      };
    });
    
    const forms = Array.from(document.querySelectorAll("form")).map(form => ({
      action: form.getAttribute("action") || "",
      method: form.getAttribute("method") || "GET",
      inputs: Array.from(form.querySelectorAll("input, select, textarea")).map(input => ({
        name: input.getAttribute("name") || "",
        type: (input as HTMLInputElement).type || input.tagName.toLowerCase(),
        required: (input as HTMLInputElement).required || false,
      })),
    }));
    
    const scripts = Array.from(document.querySelectorAll("script")).map(script => ({
      src: script.getAttribute("src") || undefined,
      inline: !script.src,
      async: script.async,
      defer: script.defer,
    }));
    
    const stylesheets = Array.from(document.querySelectorAll('link[rel="stylesheet"]')).map(link => ({
      href: link.getAttribute("href") || "",
      media: link.getAttribute("media") || undefined,
    }));
    
    const meta: Record<string, string> = {};
    document.querySelectorAll("meta").forEach(m => {
      const name = m.getAttribute("name") || m.getAttribute("property") || m.getAttribute("http-equiv");
      const content = m.getAttribute("content");
      if (name && content) meta[name] = content;
    });
    
    return {
      html: (() => {
        const snapshot = document.documentElement.cloneNode(true) as HTMLElement;
        snapshot.querySelectorAll("input").forEach(input => input.removeAttribute("value"));
        snapshot.querySelectorAll("textarea").forEach(textarea => { textarea.textContent = ""; });
        return snapshot.outerHTML;
      })(),
      textContent: document.body?.innerText || "",
      links,
      images,
      forms,
      scripts,
      stylesheets,
      meta,
    };
  });
  
  state.domSnapshot = snapshot;
}

/**
 * Collect security evidence
 */
async function collectSecurityEvidence(page: Page, state: CollectorState): Promise<void> {
  // Get cookies
  const cookies = await page.context().cookies([page.url()]);

  // Analyze headers from network entries
  const documentEntries = [...state.networkEntries].reverse().filter(e => e.resourceType === "document");
  const mainDocEntry = documentEntries.find(e => e.url === page.url()) || documentEntries[0];
  const headers = mainDocEntry?.responseHeaders || {};
  
  const securityHeaders = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
  ];
  
  const missingHeaders = securityHeaders.filter(h => !headers[h]);
  
  const insecureHeaders: Array<{ header: string; value: string; issue: string }> = [];
  if (headers["x-frame-options"]?.toLowerCase() === "allowall") {
    insecureHeaders.push({ header: "x-frame-options", value: headers["x-frame-options"], issue: "ALLOWALL allows framing by any site" });
  }
  
  // Check for mixed content
  const mixedContent: Array<{ url: string; type: "active" | "passive" }> = [];
  for (const entry of state.networkEntries) {
    if (entry.url.startsWith("http:") && page.url().startsWith("https:")) {
      const isActive = ["script", "stylesheet", "xhr", "fetch", "websocket"].includes(entry.resourceType);
      mixedContent.push({ url: entry.url, type: isActive ? "active" : "passive" });
    }
  }
  
  state.securityEvidence = {
    headers,
    missingHeaders,
    insecureHeaders,
    mixedContent,
    cookies: cookies.map(c => ({
      name: c.name,
      value: "[REDACTED]",
      domain: c.domain,
      path: c.path,
      secure: c.secure,
      httpOnly: c.httpOnly,
      sameSite: c.sameSite as "Strict" | "Lax" | "None" | undefined,
    })),
    cspViolations: state.cspViolations,
  };
}

/**
 * Capture screenshot
 */
async function captureScreenshotFn(page: Page, state: CollectorState): Promise<void> {
  try {
    state.screenshot = await page.screenshot({ fullPage: true, type: "png" });
  } catch (error) {
    logError("Failed to capture screenshot", error);
  }
}

/**
 * Capture HAR file
 */
async function captureHarFile(page: Page, state: CollectorState): Promise<void> {
  try {
    // HAR export requires a path in newer Playwright
    // We'll skip HAR for now and use network entries instead
    logger.debug("HAR export skipped - using network entries instead");
  } catch (error) {
    logError("Failed to capture HAR", error);
  }
}

/**
 * Normalize URL for deduplication
 */
function normalizeUrl(url: string): string {
  try {
    const parsed = new URL(url);
    parsed.hash = "";
    const params = new URLSearchParams(parsed.search);
    const sorted = new URLSearchParams([...params.entries()].sort());
    parsed.search = sorted.toString();
    return parsed.toString();
  } catch {
    return url;
  }
}