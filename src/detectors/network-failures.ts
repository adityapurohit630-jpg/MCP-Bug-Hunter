/**
 * Network Failures Detector
 * Detects failed network requests, 4xx/5xx responses, timeouts, etc.
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export const NetworkFailuresConfigSchema = z.object({
  enabled: z.boolean(),
  ignore_status_codes: z.array(z.number().int()).default([404, 429]),
  ignore_url_patterns: z.array(z.string()).default([]),
  treat_5xx_as_critical: z.boolean().default(true),
  treat_cors_errors_as_high: z.boolean().default(true),
});
export type NetworkFailuresConfig = z.infer<typeof NetworkFailuresConfigSchema>;

export class NetworkFailuresDetector extends BaseDetector<NetworkFailuresConfig> {
  readonly name = "network_failures";
  readonly version = "1.0.0";
  readonly description = "Detects failed network requests, HTTP errors, timeouts, and CORS issues";
  readonly tags = ["network", "backend", "api", "reliability"];
  readonly severities = ["critical", "high", "medium", "low", "info"] as const;
  
  readonly defaultConfig: NetworkFailuresConfig = {
    enabled: true,
    ignore_status_codes: [404, 429],
    ignore_url_patterns: [],
    treat_5xx_as_critical: true,
    treat_cors_errors_as_high: true,
  };
  
  readonly configSchema = NetworkFailuresConfigSchema;
  
  detect(evidence: EvidenceBundle, config: NetworkFailuresConfig): Finding[] {
    const findings: Finding[] = [];
    
    for (const [index, entry] of evidence.network.entries()) {
      // Skip successful requests
      if (!entry.isFailed && (entry.statusCode === undefined || entry.statusCode < 400)) continue;
      
      // Check ignore status codes
      if (config.ignore_status_codes.includes(entry.statusCode || 0)) continue;
      
      // Check ignore URL patterns
      const shouldIgnore = config.ignore_url_patterns.some(pattern => 
        entry.url.includes(pattern)
      );
      if (shouldIgnore) continue;
      
      // Determine severity and confidence
      let severity: Finding["severity"] = "medium";
      let confidence: Finding["confidence"] = "high";
      let title = "";
      let impact = "";
      let remediation = "";
      
      if (entry.isFailed) {
        // Network-level failure (timeout, DNS, connection refused, etc.)
        severity = "high";
        confidence = "confirmed";
        title = `Network failure: ${entry.method} ${this.getDomain(entry.url)} - ${entry.errorText || "Unknown error"}`;
        impact = "Network failures prevent resources from loading, breaking functionality or causing poor UX";
        remediation = "Investigate the network error. Check server availability, DNS configuration, firewall rules, and CORS headers.";
      } else if (entry.statusCode && entry.statusCode >= 500) {
        // 5xx server errors
        severity = config.treat_5xx_as_critical ? "critical" : "high";
        confidence = "confirmed";
        title = `Server error ${entry.statusCode}: ${entry.method} ${entry.url}`;
        impact = "Server errors indicate backend failures that can cause data loss, transaction failures, or complete service outage";
        remediation = "Check server logs for the 5xx error. Ensure proper error handling, monitoring, and alerting on server-side failures.";
      } else if (entry.statusCode === 403) {
        // Forbidden - could be auth issue or security control
        severity = "medium";
        confidence = "high";
        title = `Forbidden (403): ${entry.method} ${entry.url}`;
        impact = "403 responses may indicate broken authorization logic or overly restrictive permissions";
        remediation = "Verify if the 403 is expected (auth required) or a bug (valid user denied access). Check authorization logic.";
      } else if (entry.statusCode === 401) {
        // Unauthorized
        severity = "medium";
        confidence = "high";
        title = `Unauthorized (401): ${entry.method} ${entry.url}`;
        impact = "401 responses may indicate broken authentication flow or session management issues";
        remediation = "Verify authentication flow. Check token expiration, refresh logic, and session handling.";
      } else if (entry.statusCode && entry.statusCode >= 400) {
        // Other 4xx client errors
        severity = "low";
        confidence = "medium";
        title = `Client error ${entry.statusCode}: ${entry.method} ${entry.url}`;
        impact = "Client errors may indicate invalid requests, missing parameters, or validation issues";
        remediation = "Review the request payload and API contract. Ensure proper input validation and error messages.";
      } else {
        // Unknown failure
        severity = "medium";
        confidence = "medium";
        title = `Request failed: ${entry.method} ${entry.url}`;
        impact = "Request failed for unknown reason";
        remediation = "Investigate the network tab for more details. Check server logs and network connectivity.";
      }
      
      // Check for CORS errors
      if (this.isCorsError(entry)) {
        severity = config.treat_cors_errors_as_high ? "high" : "medium";
        confidence = "high";
        title = `CORS error: ${entry.method} ${entry.url}`;
        impact = "CORS errors prevent frontend from accessing API responses, breaking cross-origin functionality";
        remediation = "Configure proper CORS headers on the server. Ensure Access-Control-Allow-Origin, Access-Control-Allow-Methods, and Access-Control-Allow-Headers are set correctly.";
      }
      
      // Check for mixed content
      if (entry.url.startsWith("http:") && evidence.metadata.url.startsWith("https:")) {
        if (severity === "low") {
          severity = "medium" as Finding["severity"];
        }
        title = `Mixed content: ${entry.method} ${entry.url}`;
        impact = "Mixed content on HTTPS pages weakens security and may be blocked by browsers";
        remediation = "Upgrade all resource URLs to HTTPS. Ensure all assets, API calls, and third-party resources use HTTPS.";
      }
      
      const fingerprint = this.generateFingerprint(
        this.name,
        evidence.metadata.normalizedUrl,
        `${entry.method} ${entry.url} ${entry.statusCode || entry.errorText || "failed"}`,
        entry.url
      );
      
      findings.push(this.createFinding(evidence, {
        fingerprint,
        detector: this.name,
        severity,
        confidence,
        title,
        description: this.buildDescription(entry),
        url: entry.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: {
          networkIndices: [index],
        },
        reproSteps: [
          `Navigate to ${evidence.metadata.url}`,
          "Open browser DevTools Network tab",
          `Filter for ${entry.method} requests`,
          `Find request to ${entry.url}`,
          `Observe ${entry.statusCode ? `status ${entry.statusCode}` : `error: ${entry.errorText}`}`,
        ],
        expectedBehavior: `Successful ${entry.method} request (2xx status)`,
        actualBehavior: entry.statusCode ? `Received HTTP ${entry.statusCode}` : `Network error: ${entry.errorText}`,
        impact,
        remediation,
        tags: [...this.tags, entry.resourceType, `status_${entry.statusCode || "failed"}`],
        labels: {
          method: entry.method,
          resource_type: entry.resourceType,
          status_code: String(entry.statusCode || "failed"),
          domain: this.getDomain(entry.url),
        },
      }));
    }
    
    return findings;
  }
  
  private isCorsError(entry: EvidenceBundle["network"][0]): boolean {
    // Check for CORS-related error messages
    if (entry.errorText) {
      const corsPatterns = [
        "cors",
        "cross-origin",
        "access-control-allow-origin",
        "blocked by cors",
        "no 'access-control-allow-origin'",
      ];
      const lower = entry.errorText.toLowerCase();
      if (corsPatterns.some(p => lower.includes(p))) return true;
    }
    // Check for opaque response (CORS failure)
    if (entry.responseHeaders && entry.responseHeaders["access-control-allow-origin"] === undefined && entry.statusCode === 0) {
      return true;
    }
    return false;
  }
  
  private getDomain(url: string): string {
    try {
      return new URL(url).hostname;
    } catch {
      return "unknown";
    }
  }
  
  private buildDescription(entry: EvidenceBundle["network"][0]): string {
    const parts = [
      `**Request:** ${entry.method} ${entry.url}`,
      `**Resource Type:** ${entry.resourceType}`,
    ];
    
    if (entry.statusCode) {
      parts.push(`**Status:** ${entry.statusCode} ${entry.statusText || ""}`);
    }
    if (entry.errorText) {
      parts.push(`**Error:** ${entry.errorText}`);
    }
    if (entry.responseHeaders) {
      parts.push(`**Response Headers:**\n\`\`\`json\n${JSON.stringify(entry.responseHeaders, null, 2)}\n\`\`\``);
    }
    if (entry.requestHeaders) {
      parts.push(`**Request Headers:**\n\`\`\`json\n${JSON.stringify(entry.requestHeaders, null, 2)}\n\`\`\``);
    }
    if (entry.timing) {
      parts.push(`**Timing:** ${Math.round(entry.timing.requestTime)}ms`);
    }
    
    return parts.join("\n\n");
  }
}

// Register the detector
detectorRegistry.register(new NetworkFailuresDetector());