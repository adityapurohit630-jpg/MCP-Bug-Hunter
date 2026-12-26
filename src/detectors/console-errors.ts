/**
 * Console Errors Detector
 * Detects JavaScript errors, warnings, and other console messages
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export interface ConsoleErrorsConfig extends DetectorConfig {
  min_level: "log" | "info" | "warning" | "error";
  ignore_patterns: string[];
}

export const ConsoleErrorsConfigSchema = z.object({
  enabled: z.boolean(),
  min_level: z.enum(["log", "info", "warning", "error"]),
  ignore_patterns: z.array(z.string()),
});

export class ConsoleErrorsDetector extends BaseDetector<ConsoleErrorsConfig> {
  readonly name = "console_errors";
  readonly version = "1.0.0";
  readonly description = "Detects JavaScript console errors, warnings, and other messages";
  readonly tags = ["frontend", "javascript", "runtime"];
  readonly severities = ["critical", "high", "medium", "low", "info"] as const;
  
  readonly defaultConfig: ConsoleErrorsConfig = {
    enabled: true,
    min_level: "warning",
    ignore_patterns: [],
  };
  
  readonly configSchema = ConsoleErrorsConfigSchema;
  
  detect(evidence: EvidenceBundle, config: ConsoleErrorsConfig): Finding[] {
    const findings: Finding[] = [];
    const levelOrder: Record<string, number> = { log: 0, info: 1, warning: 2, error: 3, debug: 0 };
    const minLevel = levelOrder[config.min_level] ?? 1;
    
    for (const [index, entry] of evidence.console.entries()) {
      const entryLevel = levelOrder[entry.type] ?? 0;
      
      // Skip if below minimum level
      if (entryLevel < minLevel) continue;
      
      // Check ignore patterns
      const shouldIgnore = config.ignore_patterns.some(pattern => 
        entry.text.includes(pattern) || entry.stackTrace?.includes(pattern)
      );
      if (shouldIgnore) continue;
      
      // Determine severity based on console level
      let severity: Finding["severity"] = "info";
      let confidence: Finding["confidence"] = "medium";
      
      switch (entry.type) {
        case "error":
          severity = "high";
          confidence = "confirmed";
          break;
        case "warning":
          severity = "medium";
          confidence = "high";
          break;
        case "info":
          severity = "low";
          confidence = "medium";
          break;
        default:
          severity = "info";
          confidence = "low";
      }
      
      // Boost severity for certain patterns
      if (this.isCriticalError(entry.text)) {
        severity = "critical";
        confidence = "confirmed";
      }
      
      const fingerprint = this.generateFingerprint(
        this.name,
        evidence.metadata.normalizedUrl,
        entry.text,
        entry.stackTrace
      );
      
      findings.push(this.createFinding(evidence, {
        fingerprint,
        detector: this.name,
        severity,
        confidence,
        title: `Console ${entry.type}: ${this.truncate(entry.text, 80)}`,
        description: `Console ${entry.type} detected on page load.\n\n**Message:**\n\`\`\`\n${entry.text}\n\`\`\`\n\n${entry.stackTrace ? `**Stack Trace:**\n\`\`\`\n${entry.stackTrace}\n\`\`\`` : ""}`,
        url: entry.url || evidence.metadata.url,
        normalizedUrl: evidence.metadata.normalizedUrl,
        evidence: {
          consoleIndices: [index],
        },
        reproSteps: [
          `Navigate to ${evidence.metadata.url}`,
          "Open browser DevTools console",
          "Observe the error/warning message",
        ],
        expectedBehavior: "No console errors or warnings",
        actualBehavior: `Console ${entry.type}: ${entry.text}`,
        impact: this.getImpactDescription(entry.type),
        remediation: this.getRemediation(entry.type, entry.text),
        tags: [...this.tags, entry.type],
        labels: {
          console_type: entry.type,
          source_url: entry.url || "unknown",
        },
      }));
    }
    
    return findings;
  }
  
  private isCriticalError(text: string): boolean {
    const criticalPatterns = [
      "uncaught",
      "unhandledrejection",
      "securityerror",
      "cors",
      "csp",
      "content security policy",
      "cross-origin",
      "permission denied",
      "blocked by",
      "failed to load resource",
      "net::err_",
      "typeerror: cannot read",
      "typeerror: cannot set property",
      "referenceerror:",
      "syntaxerror:",
    ];
    const lower = text.toLowerCase();
    return criticalPatterns.some(p => lower.includes(p));
  }
  
  private getImpactDescription(type: string): string {
    switch (type) {
      case "error":
        return "JavaScript errors can break functionality, cause data loss, or expose security vulnerabilities";
      case "warning":
        return "Warnings indicate potential issues that may cause bugs in production or degrade user experience";
      case "info":
        return "Informational messages may leak sensitive data or indicate deprecated APIs";
      default:
        return "Console messages may indicate underlying issues";
    }
  }
  
  private getRemediation(type: string, text: string): string {
    if (type === "error") {
      return "Fix the JavaScript error by addressing the root cause in the stack trace. Add proper error handling and logging.";
    }
    if (type === "warning") {
      return "Investigate the warning - it may indicate deprecated APIs, performance issues, or future breaking changes.";
    }
    return "Review the console message and determine if it indicates a problem that needs fixing.";
  }
  
  private truncate(str: string, max: number): string {
    return str.length > max ? str.slice(0, max - 3) + "..." : str;
  }
}

// Register the detector
detectorRegistry.register(new ConsoleErrorsDetector());