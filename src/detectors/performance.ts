/**
 * Performance Detector
 * Detects performance issues using Web Vitals and resource analysis
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export const PerformanceConfigSchema = z.object({
  enabled: z.boolean(),
  thresholds: z.object({
    lcp: z.number().int().positive().default(4000),      // ms
    fid: z.number().int().positive().default(100),       // ms
    cls: z.number().default(0.25),
    ttfb: z.number().int().positive().default(800),      // ms
    fcp: z.number().int().positive().default(1800),      // ms
    max_js_size_kb: z.number().int().positive().default(500),
    max_css_size_kb: z.number().int().positive().default(200),
    max_image_size_kb: z.number().int().positive().default(1000),
    max_total_size_kb: z.number().int().positive().default(2000),
    max_requests: z.number().int().positive().default(100),
  }),
  check_resource_sizes: z.boolean().default(true),
  check_third_party: z.boolean().default(true),
});
export type PerformanceConfig = z.infer<typeof PerformanceConfigSchema>;

export class PerformanceDetector extends BaseDetector<PerformanceConfig> {
  readonly name = "performance";
  readonly version = "1.0.0";
  readonly description = "Detects performance issues (Core Web Vitals, resource sizes, request counts)";
  readonly tags = ["performance", "web-vitals", "optimization", "frontend", "ux"];
  readonly severities = ["critical", "high", "medium", "low", "info"] as const;
  
  readonly defaultConfig: PerformanceConfig = {
    enabled: true,
    thresholds: {
      lcp: 4000,
      fid: 100,
      cls: 0.25,
      ttfb: 800,
      fcp: 1800,
      max_js_size_kb: 500,
      max_css_size_kb: 200,
      max_image_size_kb: 1000,
      max_total_size_kb: 2000,
      max_requests: 100,
    },
    check_resource_sizes: true,
    check_third_party: true,
  };
  
  readonly configSchema = PerformanceConfigSchema;
  
  detect(evidence: EvidenceBundle, config: PerformanceConfig): Finding[] {
    const findings: Finding[] = [];
    const { performance, network } = evidence;
    const { thresholds } = config;
    
    // 1. Core Web Vitals
    if (performance.webVitals.lcp !== undefined && performance.webVitals.lcp > thresholds.lcp) {
      findings.push(this.createVitalFinding(evidence, "LCP", performance.webVitals.lcp, thresholds.lcp, "ms", "high"));
    }
    
    if (performance.webVitals.fid !== undefined && performance.webVitals.fid > thresholds.fid) {
      findings.push(this.createVitalFinding(evidence, "FID", performance.webVitals.fid, thresholds.fid, "ms", "high"));
    }
    
    if (performance.webVitals.cls !== undefined && performance.webVitals.cls > thresholds.cls) {
      findings.push(this.createVitalFinding(evidence, "CLS", performance.webVitals.cls, thresholds.cls, "", "high"));
    }
    
    if (performance.webVitals.ttfb !== undefined && performance.webVitals.ttfb > thresholds.ttfb) {
      findings.push(this.createVitalFinding(evidence, "TTFB", performance.webVitals.ttfb, thresholds.ttfb, "ms", "medium"));
    }
    
    if (performance.webVitals.fcp !== undefined && performance.webVitals.fcp > thresholds.fcp) {
      findings.push(this.createVitalFinding(evidence, "FCP", performance.webVitals.fcp, thresholds.fcp, "ms", "medium"));
    }
    
    // 2. Resource size analysis
    if (config.check_resource_sizes) {
      findings.push(...this.checkResourceSizes(evidence, thresholds));
    }
    
    // 3. Request count
    if (network.length > thresholds.max_requests) {
      findings.push(this.createFinding(evidence, {
        fingerprint: this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, "excessive_requests", ""),
        detector: this.name,
        severity: "medium",
        confidence: "high",
        title: `Excessive requests: ${network.length} (threshold: ${thresholds.max_requests})`,
        description: `Page makes ${network.length} network requests, exceeding the threshold of ${thresholds.max_requests}.\n\n**Breakdown by type:**\n${this.getRequestBreakdown(network)}`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: { networkIndices: network.map((_, i) => i) },
        reproSteps: [`Navigate to ${evidence.metadata.url}`, "Open DevTools Network tab", "Observe request count"],
        expectedBehavior: `≤ ${thresholds.max_requests} requests`,
        actualBehavior: `${network.length} requests`,
        impact: "Too many requests increase load time, consume bandwidth, and hurt Core Web Vitals",
        remediation: "Bundle resources, use HTTP/2 multiplexing, reduce third-party scripts, implement code splitting",
        tags: [...this.tags, "request-count"],
        labels: { request_count: String(network.length), threshold: String(thresholds.max_requests) },
      }));
    }
    
    // 4. Long tasks
    if (performance.longTasks.length > 0) {
      const longTask = performance.longTasks.reduce((max, t) => t.duration > max.duration ? t : max);
      findings.push(this.createFinding(evidence, {
        fingerprint: this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, "long_task", ""),
        detector: this.name,
        severity: longTask.duration > 100 ? "high" : "medium",
        confidence: "high",
        title: `Long task: ${Math.round(longTask.duration)}ms`,
        description: `Long task detected blocking main thread for ${Math.round(longTask.duration)}ms.\n\n**Attribution:** ${longTask.attribution?.map((a: { name: string }) => a.name).join(", ") || "unknown"}`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: { performanceMetrics: ["longTasks"] },
        reproSteps: [`Navigate to ${evidence.metadata.url}`, "Open DevTools Performance tab", "Record page load", "Look for red triangles (long tasks)"],
        expectedBehavior: "No tasks > 50ms on main thread",
        actualBehavior: `Task of ${Math.round(longTask.duration)}ms blocked main thread`,
        impact: "Long tasks cause input delay, jank, and poor FID/INP scores",
        remediation: "Break up work with scheduler.yield(), web workers, or code splitting. Optimize heavy computations.",
        tags: [...this.tags, "long-task"],
        labels: { duration_ms: String(Math.round(longTask.duration)) },
      }));
    }
    
    // 5. JavaScript heap size
    if (performance.jsHeapSize && performance.jsHeapSize.used > 50 * 1024 * 1024) { // 50MB
      findings.push(this.createFinding(evidence, {
        fingerprint: this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, "high_memory", ""),
        detector: this.name,
        severity: "medium",
        confidence: "medium",
        title: `High JS heap usage: ${Math.round(performance.jsHeapSize.used / 1024 / 1024)}MB`,
        description: `JavaScript heap usage is ${Math.round(performance.jsHeapSize.used / 1024 / 1024)}MB (limit: ${Math.round(performance.jsHeapSize.limit / 1024 / 1024)}MB).`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: { performanceMetrics: ["jsHeapSize"] },
        reproSteps: [`Navigate to ${evidence.metadata.url}`, "Open DevTools Memory tab", "Take heap snapshot"],
        expectedBehavior: "Reasonable memory usage (< 50MB for typical pages)",
        actualBehavior: `${Math.round(performance.jsHeapSize.used / 1024 / 1024)}MB used`,
        impact: "High memory usage can cause garbage collection pauses, jank, and tab crashes on mobile",
        remediation: "Fix memory leaks, detach event listeners, clear intervals, avoid global references",
        tags: [...this.tags, "memory"],
        labels: { heap_used_mb: String(Math.round(performance.jsHeapSize.used / 1024 / 1024)) },
      }));
    }
    
    // 6. Third-party impact
    if (config.check_third_party) {
      findings.push(...this.checkThirdParty(evidence));
    }
    
    return findings;
  }
  
  private createVitalFinding(
    evidence: EvidenceBundle,
    name: string,
    value: number,
    threshold: number,
    unit: string,
    severity: Finding["severity"]
  ): Finding {
    const fingerprint = this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, `vital_${name.toLowerCase()}`, "");
    
    return this.createFinding(evidence, {
      fingerprint,
      detector: this.name,
      severity,
      confidence: "confirmed",
      title: `Poor ${name}: ${value}${unit} (threshold: ${threshold}${unit})`,
      description: `Core Web Vital **${name}** is ${value}${unit}, exceeding the recommended threshold of ${threshold}${unit}.\n\n${this.getVitalDescription(name, value, threshold)}`,
      url: evidence.metadata.url,
      normalizedUrl: evidence.metadata.normalizedUrl,
      evidence: { performanceMetrics: [`webVitals.${name.toLowerCase()}`] },
      reproSteps: [`Navigate to ${evidence.metadata.url}`, "Open DevTools Performance tab", "Record page load", `Observe ${name} in Web Vitals section`],
      expectedBehavior: `${name} ≤ ${threshold}${unit}`,
      actualBehavior: `${name} = ${value}${unit}`,
      impact: this.getVitalImpact(name),
      remediation: this.getVitalRemediation(name),
      tags: [...this.tags, `web-vital`, name.toLowerCase()],
      labels: { vital: name, value: String(value), threshold: String(threshold), unit },
    });
  }
  
  private checkResourceSizes(evidence: EvidenceBundle, thresholds: PerformanceConfig["thresholds"]): Finding[] {
    const findings: Finding[] = [];
    const resources = evidence.performance.resources;
    
    let totalJsSize = 0, totalCssSize = 0, totalImageSize = 0, totalSize = 0;
    const largeResources: Array<{ url: string; size: number; type: string }> = [];
    
    for (const resource of resources) {
      const sizeKb = (resource.transferSize || resource.encodedBodySize || 0) / 1024;
      totalSize += sizeKb;
      
      if (resource.initiatorType === "script" || resource.name.endsWith(".js")) {
        totalJsSize += sizeKb;
        if (sizeKb > thresholds.max_js_size_kb) {
          largeResources.push({ url: resource.name, size: sizeKb, type: "JavaScript" });
        }
      } else if (resource.initiatorType === "css" || resource.name.endsWith(".css")) {
        totalCssSize += sizeKb;
        if (sizeKb > thresholds.max_css_size_kb) {
          largeResources.push({ url: resource.name, size: sizeKb, type: "CSS" });
        }
      } else if (["img", "image"].includes(resource.initiatorType) || /\.(png|jpg|jpeg|gif|webp|avif|svg)(\?|$)/i.test(resource.name)) {
        totalImageSize += sizeKb;
        if (sizeKb > thresholds.max_image_size_kb) {
          largeResources.push({ url: resource.name, size: sizeKb, type: "Image" });
        }
      }
    }
    
    // Total JS size
    if (totalJsSize > thresholds.max_js_size_kb) {
      findings.push(this.createFinding(evidence, {
        fingerprint: this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, "total_js_size", ""),
        detector: this.name,
        severity: "medium",
        confidence: "high",
        title: `Total JavaScript size: ${Math.round(totalJsSize)}KB (threshold: ${thresholds.max_js_size_kb}KB)`,
        description: `Total JavaScript transfer size is ${Math.round(totalJsSize)}KB.\n\n**Largest JS files:**\n${largeResources.filter(r => r.type === "JavaScript").slice(0, 5).map(r => `- ${r.url}: ${Math.round(r.size)}KB`).join("\n")}`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: { networkIndices: evidence.network.filter(n => n.resourceType === "script").map((_, i) => i) },
        reproSteps: [`Navigate to ${evidence.metadata.url}`, "Open DevTools Network tab", "Filter by JS", "Check total transfer size"],
        expectedBehavior: `Total JS ≤ ${thresholds.max_js_size_kb}KB`,
        actualBehavior: `Total JS = ${Math.round(totalJsSize)}KB`,
        impact: "Large JavaScript bundles increase parse/compile time, delay interactivity, and hurt FID/INP",
        remediation: "Code split, remove unused code, use dynamic imports, enable tree shaking, minify",
        tags: [...this.tags, "resource-size", "javascript"],
        labels: { total_kb: String(Math.round(totalJsSize)), threshold_kb: String(thresholds.max_js_size_kb) },
      }));
    }
    
    // Total CSS size
    if (totalCssSize > thresholds.max_css_size_kb) {
      findings.push(this.createFinding(evidence, {
        fingerprint: this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, "total_css_size", ""),
        detector: this.name,
        severity: "low",
        confidence: "high",
        title: `Total CSS size: ${Math.round(totalCssSize)}KB (threshold: ${thresholds.max_css_size_kb}KB)`,
        description: `Total CSS transfer size is ${Math.round(totalCssSize)}KB.`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: {},
        reproSteps: [`Navigate to ${evidence.metadata.url}`, "Open DevTools Network tab", "Filter by CSS"],
        expectedBehavior: `Total CSS ≤ ${thresholds.max_css_size_kb}KB`,
        actualBehavior: `Total CSS = ${Math.round(totalCssSize)}KB`,
        impact: "Large CSS delays rendering and increases layout shift risk",
        remediation: "Remove unused CSS, split critical/non-critical, minify",
        tags: [...this.tags, "resource-size", "css"],
        labels: { total_kb: String(Math.round(totalCssSize)), threshold_kb: String(thresholds.max_css_size_kb) },
      }));
    }
    
    // Total page size
    if (totalSize > thresholds.max_total_size_kb) {
      findings.push(this.createFinding(evidence, {
        fingerprint: this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, "total_page_size", ""),
        detector: this.name,
        severity: "medium",
        confidence: "high",
        title: `Total page size: ${Math.round(totalSize)}KB (threshold: ${thresholds.max_total_size_kb}KB)`,
        description: `Total page transfer size is ${Math.round(totalSize)}KB.\n\n**Breakdown:** JS: ${Math.round(totalJsSize)}KB, CSS: ${Math.round(totalCssSize)}KB, Images: ${Math.round(totalImageSize)}KB`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: {},
        reproSteps: [`Navigate to ${evidence.metadata.url}`, "Open DevTools Network tab", "Check total transfer size at bottom"],
        expectedBehavior: `Total page ≤ ${thresholds.max_total_size_kb}KB`,
        actualBehavior: `Total page = ${Math.round(totalSize)}KB`,
        impact: "Large pages load slowly, consume user bandwidth, and hurt conversion rates",
        remediation: "Optimize images, enable compression (Brotli/Gzip), use CDN, lazy-load non-critical resources",
        tags: [...this.tags, "resource-size", "total"],
        labels: { total_kb: String(Math.round(totalSize)), threshold_kb: String(thresholds.max_total_size_kb) },
      }));
    }
    
    return findings;
  }
  
  private checkThirdParty(evidence: EvidenceBundle): Finding[] {
    const findings: Finding[] = [];
    const thirdPartyRequests = evidence.network.filter(n => {
      try {
        const resourceDomain = new URL(n.url).hostname;
        const pageDomain = new URL(evidence.metadata.url).hostname;
        return resourceDomain !== pageDomain && !resourceDomain.endsWith(`.${pageDomain}`);
      } catch {
        return false;
      }
    });
    
    if (thirdPartyRequests.length === 0) return findings;
    
    const thirdPartySize = thirdPartyRequests.reduce((sum, n) => sum + (n.responseSize || 0), 0) / 1024;
    
    // Blocking third-party scripts in head
    const blockingThirdParty = thirdPartyRequests.filter(n => 
      n.resourceType === "script" && 
      !evidence.dom.scripts.find(s => s.src === n.url)?.async &&
      !evidence.dom.scripts.find(s => s.src === n.url)?.defer
    );
    
    if (blockingThirdParty.length > 0) {
      findings.push(this.createFinding(evidence, {
        fingerprint: this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, "blocking_third_party", ""),
        detector: this.name,
        severity: "high",
        confidence: "high",
        title: `${blockingThirdParty.length} blocking third-party scripts in <head>`,
        description: `Third-party scripts without async/defer in <head> block parsing:\n${blockingThirdParty.map(r => `- ${r.url}`).join("\n")}`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: { networkIndices: blockingThirdParty.map((_, i) => i) },
        reproSteps: [`Navigate to ${evidence.metadata.url}`, "View page source", "Check <head> for third-party scripts without async/defer"],
        expectedBehavior: "Third-party scripts use async or defer",
        actualBehavior: `${blockingThirdParty.length} blocking scripts found`,
        impact: "Blocking scripts in <head> delay FCP, LCP, and page interactivity",
        remediation: "Add async/defer to third-party scripts, move to <body>, or self-host critical scripts",
        tags: [...this.tags, "third-party", "blocking"],
        labels: { count: String(blockingThirdParty.length) },
      }));
    }
    
    if (thirdPartySize > 500) { // 500KB
      findings.push(this.createFinding(evidence, {
        fingerprint: this.generateFingerprint(this.name, evidence.metadata.normalizedUrl, "third_party_size", ""),
        detector: this.name,
        severity: "medium",
        confidence: "high",
        title: `Third-party transfer size: ${Math.round(thirdPartySize)}KB`,
        description: `${thirdPartyRequests.length} third-party requests transfer ${Math.round(thirdPartySize)}KB.\n\n**Top domains:**\n${this.getThirdPartyBreakdown(thirdPartyRequests)}`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: { networkIndices: thirdPartyRequests.map((_, i) => i) },
        reproSteps: [`Navigate to ${evidence.metadata.url}`, "Open DevTools Network tab", "Group by domain", "Identify third-party domains"],
        expectedBehavior: "Minimal third-party impact",
        actualBehavior: `${Math.round(thirdPartySize)}KB from ${thirdPartyRequests.length} third-party requests`,
        impact: "Third-party resources add latency, privacy concerns, and single points of failure",
        remediation: "Audit third-party necessity, self-host where possible, use resource hints (preconnect/dns-prefetch)",
        tags: [...this.tags, "third-party", "size"],
        labels: { size_kb: String(Math.round(thirdPartySize)), count: String(thirdPartyRequests.length) },
      }));
    }
    
    return findings;
  }
  
  private getRequestBreakdown(network: EvidenceBundle["network"]): string {
    const breakdown: Record<string, number> = {};
    for (const entry of network) {
      breakdown[entry.resourceType] = (breakdown[entry.resourceType] || 0) + 1;
    }
    return Object.entries(breakdown).map(([type, count]) => `- ${type}: ${count}`).join("\n");
  }
  
  private getThirdPartyBreakdown(requests: EvidenceBundle["network"]): string {
    const byDomain: Record<string, { count: number; size: number }> = {};
    for (const r of requests) {
      try {
        const domain = new URL(r.url).hostname;
        byDomain[domain] = {
          count: (byDomain[domain]?.count || 0) + 1,
          size: (byDomain[domain]?.size || 0) + (r.responseSize || 0),
        };
      } catch {}
    }
    return Object.entries(byDomain)
      .sort((a, b) => b[1].size - a[1].size)
      .slice(0, 5)
      .map(([domain, data]) => `- ${domain}: ${data.count} requests, ${Math.round(data.size / 1024)}KB`)
      .join("\n");
  }
  
  private getVitalDescription(name: string, value: number, threshold: number): string {
    const descriptions: Record<string, string> = {
      LCP: "Largest Contentful Paint measures when the largest content element becomes visible. High LCP means users wait longer for meaningful content.",
      FID: "First Input Delay measures time from first user interaction to browser response. High FID means the page feels unresponsive.",
      CLS: "Cumulative Layout Shift measures visual stability. High CLS means content jumps around unexpectedly.",
      TTFB: "Time to First Byte measures server response time. High TTFB indicates server or network latency issues.",
      FCP: "First Contentful Paint measures when first content appears. High FCP means users see blank screen longer.",
    };
    return descriptions[name] || "";
  }
  
  private getVitalImpact(name: string): string {
    const impacts: Record<string, string> = {
      LCP: "Poor LCP correlates with higher bounce rates, lower conversion, and poor user perception of speed",
      FID: "Poor FID makes the page feel broken - users click and nothing happens",
      CLS: "Poor CLS causes accidental clicks, reading disruption, and frustration",
      TTFB: "High TTFB delays all subsequent metrics and indicates backend issues",
      FCP: "Slow FCP increases perceived load time and abandonment",
    };
    return impacts[name] || "Core Web Vital threshold exceeded";
  }
  
  private getVitalRemediation(name: string): string {
    const remediations: Record<string, string> = {
      LCP: "Optimize LCP element: preload hero image, reduce server response time, minimize render-blocking resources, use CDN",
      FID: "Reduce main thread work: code split, remove unused JS, use web workers, break up long tasks",
      CLS: "Reserve space for images/ads/iframes with dimensions, avoid inserting content above existing content, use transform animations",
      TTFB: "Optimize server: caching, database indexes, CDN, upgrade hosting, reduce middleware",
      FCP: "Eliminate render-blocking resources, inline critical CSS, preload key resources, reduce server time",
    };
    return remediations[name] || "Optimize according to Web Vitals guidelines";
  }
}

// Register the detector
detectorRegistry.register(new PerformanceDetector());