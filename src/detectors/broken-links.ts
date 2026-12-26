/**
 * Broken Links Detector
 * Detects broken internal and external links by checking HTTP status
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export const BrokenLinksConfigSchema = z.object({
  enabled: z.boolean(),
  check_external: z.boolean().default(false),
  ignore_patterns: z.array(z.string()).default([]),
  timeout_ms: z.number().int().positive().default(10000),
  max_concurrent: z.number().int().positive().default(10),
});
export type BrokenLinksConfig = z.infer<typeof BrokenLinksConfigSchema>;

export class BrokenLinksDetector extends BaseDetector<BrokenLinksConfig> {
  readonly name = "broken_links";
  readonly version = "1.0.0";
  readonly description = "Detects broken links (404, 5xx, timeout, DNS errors) on the page";
  readonly tags = ["frontend", "seo", "ux", "content"];
  readonly severities = ["high", "medium", "low", "info"] as const;
  
  readonly defaultConfig: BrokenLinksConfig = {
    enabled: true,
    check_external: false,
    ignore_patterns: [],
    timeout_ms: 10000,
    max_concurrent: 10,
  };
  
  readonly configSchema = BrokenLinksConfigSchema;
  
  async detect(evidence: EvidenceBundle, config: BrokenLinksConfig): Promise<Finding[]> {
    const findings: Finding[] = [];
    const links = evidence.dom.links;
    const baseUrl = evidence.metadata.url;
    const baseDomain = new URL(baseUrl).hostname;
    
    // Filter links to check
    const linksToCheck = links.filter(link => {
      const href = link.href.trim();
      if (!href) return false;
      if (href.startsWith("javascript:") || href.startsWith("mailto:") || href.startsWith("tel:")) return false;
      if (href.startsWith("#")) return false; // Anchor links
      
      // Check ignore patterns
      if (config.ignore_patterns.some(p => href.includes(p))) return false;
      
      // Check if external
      try {
        const linkUrl = new URL(href, baseUrl);
        const isExternal = linkUrl.hostname !== baseDomain;
        if (isExternal && !config.check_external) return false;
      } catch {
        return false;
      }
      
      return true;
    });
    
    if (linksToCheck.length === 0) return findings;
    
    // Check links in batches
    const results = await this.checkLinks(linksToCheck, baseUrl, config);
    
    for (const result of results) {
      if (result.ok) continue;
      
      const fingerprint = this.generateFingerprint(
        this.name,
        evidence.metadata.normalizedUrl,
        `broken_${result.url}_${result.status || result.error}`,
        result.url
      );
      
      // Determine severity
      let severity: Finding["severity"] = "medium";
      if (result.status && result.status >= 500) severity = "high";
      else if (result.status === 404) severity = "medium";
      else if (result.error?.includes("timeout")) severity = "low";
      else if (result.error?.includes("ENOTFOUND") || result.error?.includes("DNS")) severity = "low";
      
      findings.push(this.createFinding(evidence, {
        fingerprint,
        detector: this.name,
        severity,
        confidence: result.status ? "confirmed" : "high",
        title: `Broken link: ${result.status || result.error} - ${result.url}`,
        description: `Broken link found on page.\n\n**Link:** ${result.url}\n**Link Text:** ${result.linkText || "(no text)"}\n**Status:** ${result.status || "N/A"}\n**Error:** ${result.error || "N/A"}`,
        url: result.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: {
          domSelectors: [`a[href="${result.originalHref}"]`],
        },
        reproSteps: [
          `Navigate to ${evidence.metadata.url}`,
          `Find link "${result.linkText || result.originalHref}"`,
          `Click or navigate to ${result.url}`,
          `Observe ${result.status ? `HTTP ${result.status}` : result.error}`,
        ],
        expectedBehavior: "Link returns 2xx status code",
        actualBehavior: result.status ? `Returns HTTP ${result.status}` : `Error: ${result.error}`,
        impact: this.getImpact(severity, result.url),
        remediation: this.getRemediation(result),
        tags: [...this.tags, result.status ? `status_${result.status}` : "error"],
        labels: {
          original_href: result.originalHref,
          link_text: result.linkText || "",
          is_external: String(result.isExternal),
          status: String(result.status || "error"),
        },
      }));
    }
    
    return findings;
  }
  
  private async checkLinks(
    links: EvidenceBundle["dom"]["links"],
    baseUrl: string,
    config: BrokenLinksConfig
  ): Promise<Array<{
    url: string;
    originalHref: string;
    linkText: string;
    isExternal: boolean;
    ok: boolean;
    status?: number;
    error?: string;
  }>> {
    const results: Array<{
      url: string;
      originalHref: string;
      linkText: string;
      isExternal: boolean;
      ok: boolean;
      status?: number;
      error?: string;
    }> = [];
    
    const queue = [...links];
    const running = new Set<Promise<void>>();
    const maxConcurrent = config.max_concurrent;
    
    const processQueue = async () => {
      while (queue.length > 0) {
        const link = queue.shift()!;
        const href = link.href.trim();
        let absoluteUrl: string;
        
        try {
          absoluteUrl = new URL(href, baseUrl).toString();
        } catch {
          results.push({ url: href, originalHref: href, linkText: link.text, isExternal: false, ok: false, error: "Invalid URL" });
          continue;
        }
        
        const isExternal = new URL(absoluteUrl).hostname !== new URL(baseUrl).hostname;
        
        const promise = this.checkSingleLink(absoluteUrl, config.timeout_ms)
          .then(({ ok, status, error }) => {
            results.push({ url: absoluteUrl, originalHref: href, linkText: link.text, isExternal, ok, status, error });
          })
          .catch(error => {
            results.push({ url: absoluteUrl, originalHref: href, linkText: link.text, isExternal, ok: false, error: error.message });
          });
        
        running.add(promise);
        promise.finally(() => running.delete(promise));
        
        if (running.size >= maxConcurrent) {
          await Promise.race(running);
        }
      }
      
      await Promise.all(running);
    };
    
    await processQueue();
    return results;
  }
  
  private async checkSingleLink(url: string, timeoutMs: number): Promise<{ ok: boolean; status?: number; error?: string }> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    
    try {
      const response = await fetch(url, {
        method: "HEAD",
        signal: controller.signal,
        redirect: "follow",
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; BugHunter/1.0)",
        },
      });
      
      clearTimeout(timeout);
      
      if (response.ok) {
        return { ok: true, status: response.status };
      }
      
      return { ok: false, status: response.status };
    } catch (error) {
      clearTimeout(timeout);
      if (error instanceof DOMException && error.name === "AbortError") {
        return { ok: false, error: "Timeout" };
      }
      if (error instanceof TypeError && error.message.includes("fetch")) {
        return { ok: false, error: error.message };
      }
      return { ok: false, error: error instanceof Error ? error.message : String(error) };
    }
  }
  
  private getImpact(severity: Finding["severity"], url: string): string {
    switch (severity) {
      case "high":
        return `Broken link to ${url} returns server error - indicates backend issues or deleted content`;
      case "medium":
        return `Broken link to ${url} returns 404 - poor UX, hurts SEO, users can't access content`;
      case "low":
        return `Link to ${url} times out or has DNS issues - intermittent availability`;
      default:
        return `Broken link detected: ${url}`;
    }
  }
  
  private getRemediation(result: { status?: number; error?: string; isExternal: boolean }): string {
    if (result.status && result.status >= 500) {
      return "Fix the server error. Check backend logs, database connectivity, and service health.";
    }
    if (result.status === 404) {
      return result.isExternal
        ? "Update the link to the correct URL or remove if content no longer exists."
        : "Restore the missing page, set up a redirect, or update the link.";
    }
    if (result.error?.includes("timeout")) {
      return "Investigate server performance or network connectivity. Consider increasing timeout or optimizing the endpoint.";
    }
    if (result.error?.includes("ENOTFOUND") || result.error?.includes("DNS")) {
      return "Check DNS configuration for the domain. Ensure the domain exists and resolves correctly.";
    }
    return "Investigate the link and fix or remove it.";
  }
}

// Register the detector
detectorRegistry.register(new BrokenLinksDetector());