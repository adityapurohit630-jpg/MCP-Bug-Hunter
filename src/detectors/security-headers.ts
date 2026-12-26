/**
 * Security Headers Detector
 * Detects missing or misconfigured security headers
 * Note: Often out of scope for bug bounties, but useful for general assessments
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export const SecurityHeadersConfigSchema = z.object({
  enabled: z.boolean(),
  check: z.array(z.string()).default([
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
  ]),
  require_hsts_preload: z.boolean().default(false),
  require_csp_frame_ancestors: z.boolean().default(false),
});
export type SecurityHeadersConfig = z.infer<typeof SecurityHeadersConfigSchema>;

const HEADER_INFO: Record<string, {
  name: string;
  description: string;
  severity: Finding["severity"];
  remediation: string;
}> = {
  "strict-transport-security": {
    name: "Strict-Transport-Security (HSTS)",
    description: "Forces HTTPS and prevents SSL stripping attacks",
    severity: "high",
    remediation: "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' header. Ensure all subdomains support HTTPS before enabling.",
  },
  "content-security-policy": {
    name: "Content-Security-Policy (CSP)",
    description: "Prevents XSS by controlling resource loading",
    severity: "high",
    remediation: "Implement a restrictive CSP with default-src 'self', script-src with nonces/hashes, and frame-ancestors 'none'. Test thoroughly before enforcing.",
  },
  "x-frame-options": {
    name: "X-Frame-Options",
    description: "Prevents clickjacking by controlling framing",
    severity: "medium",
    remediation: "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN'. Prefer CSP frame-ancestors directive for modern browsers.",
  },
  "x-content-type-options": {
    name: "X-Content-Type-Options",
    description: "Prevents MIME type sniffing",
    severity: "medium",
    remediation: "Add 'X-Content-Type-Options: nosniff' header.",
  },
  "referrer-policy": {
    name: "Referrer-Policy",
    description: "Controls referrer information sent with requests",
    severity: "low",
    remediation: "Add 'Referrer-Policy: strict-origin-when-cross-origin' or stricter based on privacy requirements.",
  },
  "permissions-policy": {
    name: "Permissions-Policy",
    description: "Controls browser features and APIs available to the page",
    severity: "low",
    remediation: "Add 'Permissions-Policy' header to restrict unnecessary features (geolocation, camera, microphone, etc.).",
  },
  "cross-origin-opener-policy": {
    name: "Cross-Origin-Opener-Policy (COOP)",
    description: "Isolates browsing context from cross-origin documents",
    severity: "low",
    remediation: "Add 'Cross-Origin-Opener-Policy: same-origin' for better isolation.",
  },
  "cross-origin-embedder-policy": {
    name: "Cross-Origin-Embedder-Policy (COEP)",
    description: "Prevents loading cross-origin resources without permission",
    severity: "low",
    remediation: "Add 'Cross-Origin-Embedder-Policy: require-corp' after ensuring all resources support CORS.",
  },
  "cross-origin-resource-policy": {
    name: "Cross-Origin-Resource-Policy (CORP)",
    description: "Controls which origins can load the resource",
    severity: "low",
    remediation: "Add 'Cross-Origin-Resource-Policy: same-origin' or 'same-site' on resources.",
  },
};

export class SecurityHeadersDetector extends BaseDetector<SecurityHeadersConfig> {
  readonly name = "security_headers";
  readonly version = "1.0.0";
  readonly description = "Detects missing or misconfigured security headers";
  readonly tags = ["security", "headers", "hardening", "compliance"];
  readonly severities = ["critical", "high", "medium", "low", "info"] as const;
  
  readonly defaultConfig: SecurityHeadersConfig = {
    enabled: true,
    check: Object.keys(HEADER_INFO),
    require_hsts_preload: false,
    require_csp_frame_ancestors: false,
  };
  
  readonly configSchema = SecurityHeadersConfigSchema;
  
  detect(evidence: EvidenceBundle, config: SecurityHeadersConfig): Finding[] {
    const findings: Finding[] = [];
    const headers = evidence.security.headers;
    const missingHeaders = evidence.security.missingHeaders;
    
    // Check each configured header
    for (const headerName of config.check) {
      const info = HEADER_INFO[headerName];
      if (!info) continue;
      
      const headerValue = headers[headerName];
      const isMissing = missingHeaders.includes(headerName);
      
      if (isMissing || !headerValue) {
        const fingerprint = this.generateFingerprint(
          this.name,
          evidence.metadata.normalizedUrl,
          `missing_${headerName}`,
          headerName
        );
        
        findings.push(this.createFinding(evidence, {
          fingerprint,
          detector: this.name,
          severity: info.severity,
          confidence: "confirmed",
          title: `Missing security header: ${info.name}`,
          description: `The security header **${info.name}** is not present in the HTTP response.\n\n**What it does:** ${info.description}\n\n**Current headers:**\n\`\`\`json\n${JSON.stringify(headers, null, 2)}\n\`\`\``,
          url: evidence.metadata.url,
          normalizedUrl: evidence.metadata.normalizedUrl,
          evidence: {
            securityIssues: [`missing_${headerName}`],
          },
          reproSteps: [
            `Navigate to ${evidence.metadata.url}`,
            "Open browser DevTools Network tab",
            "Click on the main document request",
            "Check Response Headers for security headers",
            `Observe missing ${info.name}`,
          ],
          expectedBehavior: `${info.name} header is present with secure configuration`,
          actualBehavior: `${info.name} header is missing`,
          impact: this.getImpact(info.severity, info.name),
          remediation: info.remediation,
          tags: [...this.tags, headerName, "missing"],
          labels: {
            header: headerName,
            type: "missing",
          },
        }));
      } else {
        // Header present - check for misconfigurations
        const misconfigFindings = this.checkMisconfigurations(
          headerName,
          headerValue,
          evidence,
          config
        );
        findings.push(...misconfigFindings);
      }
    }
    
    return findings;
  }
  
  private checkMisconfigurations(
    headerName: string,
    value: string,
    evidence: EvidenceBundle,
    config: SecurityHeadersConfig
  ): Finding[] {
    const findings: Finding[] = [];
    const lowerValue = value.toLowerCase();
    
    switch (headerName) {
      case "strict-transport-security": {
        // Check max-age
        const maxAgeMatch = lowerValue.match(/max-age=(\d+)/);
        if (maxAgeMatch) {
          const maxAge = parseInt(maxAgeMatch[1], 10);
          if (maxAge < 31536000) { // Less than 1 year
            findings.push(this.createMisconfigFinding(
              evidence,
              headerName,
              "low",
              `HSTS max-age too short: ${maxAge} seconds (recommended: ≥ 31536000)`,
              "Increase max-age to at least 31536000 (1 year)",
              value
            ));
          }
        }
        // Check includeSubDomains
        if (!lowerValue.includes("includesubdomains")) {
          findings.push(this.createMisconfigFinding(
            evidence,
            headerName,
            "medium",
            "HSTS missing includeSubDomains directive",
            "Add 'includeSubDomains' to protect all subdomains",
            value
          ));
        }
        // Check preload
        if (config.require_hsts_preload && !lowerValue.includes("preload")) {
          findings.push(this.createMisconfigFinding(
            evidence,
            headerName,
            "info",
            "HSTS missing preload directive (required for HSTS preload list)",
            "Add 'preload' and submit to hstspreload.org",
            value
          ));
        }
        break;
      }
      
      case "content-security-policy": {
        // Check for unsafe-inline
        if (lowerValue.includes("'unsafe-inline'")) {
          findings.push(this.createMisconfigFinding(
            evidence,
            headerName,
            "high",
            "CSP contains 'unsafe-inline' (allows inline scripts/styles)",
            "Replace with nonces or hashes for inline scripts. Remove 'unsafe-inline'.",
            value
          ));
        }
        // Check for unsafe-eval
        if (lowerValue.includes("'unsafe-eval'")) {
          findings.push(this.createMisconfigFinding(
            evidence,
            headerName,
            "high",
            "CSP contains 'unsafe-eval' (allows eval())",
            "Remove 'unsafe-eval'. Refactor code to avoid eval().",
            value
          ));
        }
        // Check for frame-ancestors
        if (config.require_csp_frame_ancestors && !lowerValue.includes("frame-ancestors")) {
          findings.push(this.createMisconfigFinding(
            evidence,
            headerName,
            "medium",
            "CSP missing frame-ancestors directive (clickjacking protection)",
            "Add 'frame-ancestors 'none'' or 'frame-ancestors 'self''",
            value
          ));
        }
        // Check for wildcards
        if (lowerValue.includes("'*'") || lowerValue.includes('"*"') || lowerValue.includes("https:") || lowerValue.includes("data:")) {
          findings.push(this.createMisconfigFinding(
            evidence,
            headerName,
            "medium",
            "CSP contains overly permissive directives (* or data:)",
            "Restrict CSP directives to specific trusted domains only",
            value
          ));
        }
        break;
      }
      
      case "x-frame-options": {
        if (lowerValue === "allowall") {
          findings.push(this.createMisconfigFinding(
            evidence,
            headerName,
            "critical",
            "X-Frame-Options: ALLOWALL (allows framing by any site)",
            "Change to 'DENY' or 'SAMEORIGIN'",
            value
          ));
        }
        break;
      }
      
      case "permissions-policy": {
        // Check for overly permissive policies
        if (lowerValue.includes("*")) {
          findings.push(this.createMisconfigFinding(
            evidence,
            headerName,
            "medium",
            "Permissions-Policy contains wildcard (*) allowing all origins",
            "Restrict permissions to specific origins or 'self'",
            value
          ));
        }
        break;
      }
    }
    
    return findings;
  }
  
  private createMisconfigFinding(
    evidence: EvidenceBundle,
    headerName: string,
    severity: Finding["severity"],
    title: string,
    remediation: string,
    value: string
  ): Finding {
    const info = HEADER_INFO[headerName];
    const fingerprint = this.generateFingerprint(
      this.name,
      evidence.metadata.normalizedUrl,
      `misconfig_${headerName}_${title}`,
      headerName
    );
    
    return this.createFinding(evidence, {
      fingerprint,
      detector: this.name,
      severity,
      confidence: "high",
      title: `Misconfigured ${info?.name || headerName}: ${title}`,
      description: `The security header **${info?.name || headerName}** is present but misconfigured.\n\n**Issue:** ${title}\n\n**Current value:**\n\`\`\`\n${value}\n\`\`\``,
      url: evidence.metadata.url,
      normalizedUrl: evidence.metadata.normalizedUrl,
      evidence: {
        securityIssues: [`misconfig_${headerName}`],
      },
      reproSteps: [
        `Navigate to ${evidence.metadata.url}`,
        "Open browser DevTools Network tab",
        "Click on the main document request",
        "Check Response Headers",
        `Observe ${headerName}: ${value}`,
      ],
      expectedBehavior: `${info?.name || headerName} is properly configured`,
      actualBehavior: title,
      impact: this.getImpact(severity, info?.name || headerName),
      remediation,
      tags: [...this.tags, headerName, "misconfigured"],
      labels: {
        header: headerName,
        type: "misconfigured",
      },
    });
  }
  
  private getImpact(severity: Finding["severity"], headerName: string): string {
    const impacts: Record<string, string> = {
      critical: `${headerName} misconfiguration allows critical attacks (clickjacking, SSL stripping)`,
      high: `${headerName} misconfiguration significantly weakens security posture`,
      medium: `${headerName} misconfiguration reduces defense-in-depth`,
      low: `${headerName} misconfiguration is a minor hardening gap`,
      info: `${headerName} configuration could be improved`,
    };
    return impacts[severity] || "Security header issue detected";
  }
}

// Register the detector
detectorRegistry.register(new SecurityHeadersDetector());