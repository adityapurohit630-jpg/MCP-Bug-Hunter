/**
 * Mixed Content Detector
 * Detects HTTP resources loaded on HTTPS pages
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export const MixedContentConfigSchema = z.object({
  enabled: z.boolean(),
  check_passive: z.boolean().default(true), // images, video, audio
  check_active: z.boolean().default(true),  // scripts, styles, xhr, fetch
  ignore_domains: z.array(z.string()).default([]),
});
export type MixedContentConfig = z.infer<typeof MixedContentConfigSchema>;

const PASSIVE_TYPES = ["image", "video", "audio", "font", "manifest"];
const ACTIVE_TYPES = ["script", "stylesheet", "xhr", "fetch", "websocket", "eventsource", "object", "embed"];

export class MixedContentDetector extends BaseDetector<MixedContentConfig> {
  readonly name = "mixed_content";
  readonly version = "1.0.0";
  readonly description = "Detects mixed content (HTTP resources on HTTPS pages)";
  readonly tags = ["security", "https", "mixed-content", "tls"];
  readonly severities = ["critical", "high", "medium", "low", "info"] as const;
  
  readonly defaultConfig: MixedContentConfig = {
    enabled: true,
    check_passive: true,
    check_active: true,
    ignore_domains: [],
  };
  
  readonly configSchema = MixedContentConfigSchema;
  
  detect(evidence: EvidenceBundle, config: MixedContentConfig): Finding[] {
    // Only check if main page is HTTPS
    if (!evidence.metadata.url.startsWith("https:")) {
      return [];
    }
    
    const findings: Finding[] = [];
    const mixedContent = evidence.security.mixedContent;
    
    for (const item of mixedContent) {
      const url = item.url;
      const type = item.type;
      
      // Check ignore domains
      try {
        const hostname = new URL(url).hostname;
        if (config.ignore_domains.some(d => hostname === d || hostname.endsWith(`.${d}`))) {
          continue;
        }
      } catch {
        continue;
      }
      
      // Check if we should report this type
      const isPassive = PASSIVE_TYPES.some(t => url.includes(t) || type === "passive");
      const isActive = ACTIVE_TYPES.some(t => url.includes(t) || type === "active");
      
      if (isPassive && !config.check_passive) continue;
      if (isActive && !config.check_active) continue;
      
      // Determine severity
      let severity: Finding["severity"] = type === "active" ? "high" : "medium";
      let confidence: Finding["confidence"] = "confirmed";
      
      // Active mixed content is more dangerous
      if (type === "active") {
        severity = "high";
      }
      
      // Check if it's a script or stylesheet (most dangerous)
      const isScriptOrStyle = url.endsWith(".js") || url.endsWith(".css") || 
        evidence.network.some(n => n.url === url && ["script", "stylesheet"].includes(n.resourceType));
      if (isScriptOrStyle) {
        severity = "critical";
      }
      
      const fingerprint = this.generateFingerprint(
        this.name,
        evidence.metadata.normalizedUrl,
        `mixed_${type}_${url}`,
        url
      );
      
      findings.push(this.createFinding(evidence, {
        fingerprint,
        detector: this.name,
        severity,
        confidence,
        title: `${type === "active" ? "Active" : "Passive"} mixed content: ${url}`,
        description: `Mixed content detected on HTTPS page.\n\n**Resource:** ${url}\n**Type:** ${type} (${isScriptOrStyle ? "script/stylesheet" : "other"})\n**Resource Type:** ${this.getResourceTypeFromUrl(url, evidence)}`,
        url: evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: {
          networkIndices: evidence.network
            .map((n, i) => n.url === url ? i : -1)
            .filter(i => i >= 0),
          securityIssues: [`mixed_content_${type}`],
        },
        reproSteps: [
          `Navigate to ${evidence.metadata.url} (HTTPS)`,
          "Open browser DevTools Console",
          "Look for mixed content warnings",
          `Find request to ${url}`,
          "Observe that HTTP resource is loaded on HTTPS page",
        ],
        expectedBehavior: "All resources loaded over HTTPS",
        actualBehavior: `HTTP resource loaded on HTTPS page: ${url}`,
        impact: this.getImpact(type, isScriptOrStyle),
        remediation: this.getRemediation(url, type),
        tags: [...this.tags, type, isScriptOrStyle ? "script-style" : "other"],
        labels: {
          mixed_content_type: type,
          resource_url: url,
          is_script_or_style: String(isScriptOrStyle),
        },
      }));
    }
    
    return findings;
  }
  
  private getResourceTypeFromUrl(url: string, evidence: EvidenceBundle): string {
    const entry = evidence.network.find(n => n.url === url);
    return entry?.resourceType || "unknown";
  }
  
  private getImpact(type: "active" | "passive", isScriptOrStyle: boolean): string {
    if (type === "active") {
      if (isScriptOrStyle) {
        return "Active mixed content (scripts/stylesheets) allows full page compromise - attackers can inject malicious code, steal data, or take over the page";
      }
      return "Active mixed content (XHR, fetch, WebSocket) can be intercepted and modified, breaking application logic and exposing data";
    }
    return "Passive mixed content (images, media) weakens HTTPS guarantee and can be used for tracking or content injection";
  }
  
  private getRemediation(url: string, type: "active" | "passive"): string {
    const httpsUrl = url.replace(/^http:/, "https:");
    return `Update the resource URL to HTTPS: ${httpsUrl}. If the resource doesn't support HTTPS, host it locally or find an alternative. For third-party resources, contact the provider to enable HTTPS.`;
  }
}

// Register the detector
detectorRegistry.register(new MixedContentDetector());