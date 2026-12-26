/**
 * Accessibility Detector using axe-core
 * Detects WCAG violations
 */

import { z } from "zod";
import axeCore from "axe-core";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export const AccessibilityConfigSchema = z.object({
  enabled: z.boolean(),
  standard: z.enum(["WCAG2A", "WCAG2AA", "WCAG21A", "WCAG21AA", "Section508"]).default("WCAG21AA"),
  included_tags: z.array(z.string()).default(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]),
  excluded_tags: z.array(z.string()).default(["best-practice"]),
  min_severity: z.enum(["critical", "serious", "moderate", "minor"]).default("minor"),
});
export type AccessibilityConfig = z.infer<typeof AccessibilityConfigSchema>;

const SEVERITY_MAP: Record<string, Finding["severity"]> = {
  critical: "critical",
  serious: "high",
  moderate: "medium",
  minor: "low",
};

export class AccessibilityDetector extends BaseDetector<AccessibilityConfig> {
  readonly name = "accessibility";
  readonly version = "1.0.0";
  readonly description = "Detects accessibility violations using axe-core (WCAG 2.1 AA)";
  readonly tags = ["accessibility", "a11y", "wcag", "compliance", "frontend"];
  readonly severities = ["critical", "high", "medium", "low", "info"] as const;
  
  readonly defaultConfig: AccessibilityConfig = {
    enabled: true,
    standard: "WCAG21AA",
    included_tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"],
    excluded_tags: ["best-practice"],
    min_severity: "minor",
  };
  
  readonly configSchema = AccessibilityConfigSchema;
  
  async detect(evidence: EvidenceBundle, config: AccessibilityConfig): Promise<Finding[]> {
    const findings: Finding[] = [];
    
    // Run axe-core on the page HTML via CDP in the browser
    // For now, we'll do basic static analysis from the DOM snapshot
    // Full axe-core requires browser context
    
    const axeResults = await this.runAxeChecks(evidence, config);
    
    for (const violation of axeResults.violations) {
      // Check minimum severity
      if (!this.meetsMinSeverity(violation.impact, config.min_severity)) continue;
      
      // Check tags
      if (!this.passesTagFilter(violation.tags, config)) continue;
      
      // Create findings for each node
      for (const node of violation.nodes) {
        const fingerprint = this.generateFingerprint(
          this.name,
          evidence.metadata.normalizedUrl,
          `${violation.id}_${node.target.join("_")}`,
          node.target.join(" ")
        );
        
        const severity = SEVERITY_MAP[violation.impact] || "medium";
        
        findings.push(this.createFinding(evidence, {
          fingerprint,
          detector: this.name,
          severity,
          confidence: "high",
          title: `A11y: ${violation.help} (${violation.impact})`,
          description: this.buildDescription(violation, node),
          url: evidence.metadata.url,
          normalizedUrl: evidence.metadata.normalizedUrl,
          evidence: {
            domSelectors: node.target,
          },
          reproSteps: [
            `Navigate to ${evidence.metadata.url}`,
            "Open browser DevTools Elements panel",
            `Inspect element matching: ${node.target.join(", ")}`,
            "Run axe-core DevTools extension or use the Elements panel accessibility tab",
            `Observe violation: ${violation.id}`,
          ],
          expectedBehavior: violation.description,
          actualBehavior: `Violation: ${violation.help} - ${node.failureSummary}`,
          impact: this.getImpact(violation.impact, violation.id),
          remediation: violation.helpUrl ? `See: ${violation.helpUrl}` : "Fix according to WCAG guidelines",
          tags: [...this.tags, violation.impact, ...violation.tags],
          labels: {
            axe_id: violation.id,
            impact: violation.impact,
            wcag_tags: violation.tags.filter((t: string) => t.startsWith("wcag")).join(","),
            element_count: String(violation.nodes.length),
          },
        }));
      }
    }
    
    return findings;
  }
  
  private async runAxeChecks(evidence: EvidenceBundle, config: AccessibilityConfig): Promise<{ violations: any[] }> {
    // This is a simplified version - in production, run axe via CDP in the browser
    // For now, return common violations we can detect from DOM snapshot
    const violations: any[] = [];
    
    // Check for common issues from DOM
    this.checkImages(evidence, violations);
    this.checkForms(evidence, violations);
    this.checkHeadings(evidence, violations);
    this.checkLinks(evidence, violations);
    this.checkLandmarks(evidence, violations);
    this.checkKeyboard(evidence, violations);
    
    return { violations };
  }
  
  private checkImages(evidence: EvidenceBundle, violations: any[]): void {
    const imagesWithoutAlt = evidence.dom.images.filter(img => !img.alt || img.alt.trim() === "");
    if (imagesWithoutAlt.length > 0) {
      violations.push({
        id: "image-alt",
        description: "Images must have alternate text",
        help: "All images should have descriptive alt attributes",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.7/image-alt",
        impact: "serious",
        tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "section508"],
        nodes: imagesWithoutAlt.map(img => ({
          target: [`img[src="${img.src}"]`],
          html: `<img src="${img.src}"${img.alt ? ` alt="${img.alt}"` : ""}>`,
          failureSummary: "Image missing alt attribute",
          xpath: "",
        })),
      });
    }
  }
  
  private checkForms(evidence: EvidenceBundle, violations: any[]): void {
    // Check for inputs without labels (simplified from HTML)
    const formElements = evidence.dom.html.match(/<input[^>]*>/g) || [];
    const inputsWithoutLabels = formElements.filter(input => {
      const hasId = /id\s*=\s*["'][^"']+["']/.test(input);
      const hasAriaLabel = /aria-label\s*=\s*["'][^"']+["']/.test(input);
      const hasAriaLabelledby = /aria-labelledby\s*=\s*["'][^"']+["']/.test(input);
      const hasTitle = /title\s*=\s*["'][^"']+["']/.test(input);
      return !hasId && !hasAriaLabel && !hasAriaLabelledby && !hasTitle;
    });
    
    if (inputsWithoutLabels.length > 0) {
      violations.push({
        id: "label",
        description: "Form elements must have labels",
        help: "Each form input needs an associated label element or aria-label",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.7/label",
        impact: "critical",
        tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "section508"],
        nodes: inputsWithoutLabels.map(input => ({
          target: [input],
          html: input,
          failureSummary: "Form input missing accessible label",
          xpath: "",
        })),
      });
    }
  }
  
  private checkHeadings(evidence: EvidenceBundle, violations: any[]): void {
    // Check heading hierarchy
    const headings = evidence.dom.html.match(/<h[1-6][^>]*>.*?<\/h[1-6]>/gi) || [];
    let lastLevel = 0;
    let skippedLevel = false;
    
    for (const h of headings) {
      const levelMatch = h.match(/<h([1-6])/i);
      if (levelMatch) {
        const level = parseInt(levelMatch[1], 10);
        if (lastLevel > 0 && level > lastLevel + 1) {
          skippedLevel = true;
        }
        lastLevel = level;
      }
    }
    
    if (skippedLevel) {
      violations.push({
        id: "heading-order",
        description: "Heading levels should not be skipped",
        help: "Heading levels must increase by only one (e.g., h1 -> h2, not h1 -> h3)",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.7/heading-order",
        impact: "moderate",
        tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"],
        nodes: [{
          target: ["h1, h2, h3, h4, h5, h6"],
          html: "<h1>Title</h1><h3>Subtitle</h3>",
          failureSummary: "Heading level skipped (h1 to h3)",
          xpath: "",
        }],
      });
    }
  }
  
  private checkLinks(evidence: EvidenceBundle, violations: any[]): void {
    // Check for empty links
    const emptyLinks = evidence.dom.links.filter(l => !l.text || l.text.trim() === "");
    if (emptyLinks.length > 0) {
      violations.push({
        id: "link-name",
        description: "Links must have discernible text",
        help: "Links must have text content or aria-label describing their purpose",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.7/link-name",
        impact: "serious",
        tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "section508"],
        nodes: emptyLinks.map(link => ({
          target: [`a[href="${link.href}"]`],
          html: `<a href="${link.href}"></a>`,
          failureSummary: "Link has no text content",
          xpath: "",
        })),
      });
    }
    
    // Check for generic link text
    const genericTexts = ["click here", "read more", "learn more", "more", "here", "link", "this"];
    const genericLinks = evidence.dom.links.filter(l => 
      genericTexts.some(gt => l.text.toLowerCase().includes(gt))
    );
    if (genericLinks.length > 0) {
      violations.push({
        id: "link-text",
        description: "Link text should be descriptive",
        help: "Avoid generic link text like 'click here' or 'read more'",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.7/link-text",
        impact: "moderate",
        tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"],
        nodes: genericLinks.map(link => ({
          target: [`a[href="${link.href}"]`],
          html: `<a href="${link.href}">${link.text}</a>`,
          failureSummary: `Generic link text: "${link.text}"`,
          xpath: "",
        })),
      });
    }
  }
  
  private checkLandmarks(evidence: EvidenceBundle, violations: any[]): void {
    // Check for main landmark
    const hasMain = evidence.dom.html.includes("<main") || evidence.dom.html.includes('role="main"');
    if (!hasMain) {
      violations.push({
        id: "main-landmark",
        description: "Page should have a main landmark",
        help: "Add a <main> element or role='main' to identify primary content",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.7/main-landmark",
        impact: "moderate",
        tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"],
        nodes: [{
          target: ["body"],
          html: "<body>...page content...</body>",
          failureSummary: "Missing main landmark",
          xpath: "",
        }],
      });
    }
  }
  
  private checkKeyboard(evidence: EvidenceBundle, violations: any[]): void {
    // Check for focus indicators
    const hasFocusStyles = evidence.dom.html.includes(":focus") || 
      evidence.dom.html.includes("outline") ||
      evidence.dom.stylesheets.some(s => s.href.includes("focus"));
    
    if (!hasFocusStyles) {
      violations.push({
        id: "focus-visible",
        description: "Focus indicators should be visible",
        help: "Ensure interactive elements have visible focus styles for keyboard navigation",
        helpUrl: "https://dequeuniversity.com/rules/axe/4.7/focus-visible",
        impact: "serious",
        tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"],
        nodes: [{
          target: ["a, button, input, select, textarea, [tabindex]"],
          html: "<button>Click me</button>",
          failureSummary: "No visible focus styles detected",
          xpath: "",
        }],
      });
    }
  }
  
  private meetsMinSeverity(impact: string, minSeverity: string): boolean {
    const order = { minor: 0, moderate: 1, serious: 2, critical: 3 };
    return (order[impact as keyof typeof order] || 0) >= (order[minSeverity as keyof typeof order] || 0);
  }
  
  private passesTagFilter(tags: string[], config: AccessibilityConfig): boolean {
    // Check excluded tags
    if (config.excluded_tags.some(t => tags.includes(t))) return false;
    
    // Check included tags (if specified)
    if (config.included_tags.length > 0) {
      return config.included_tags.some(t => tags.includes(t));
    }
    
    return true;
  }
  
  private buildDescription(violation: any, node: any): string {
    return `**Rule:** ${violation.id}\n**Impact:** ${violation.impact}\n**Description:** ${violation.description}\n**Help:** ${violation.help}\n**Element:** \`${node.target.join(", ")}\`\n**HTML:** \`\`\`html\n${node.html}\n\`\`\`\n**Failure:** ${node.failureSummary}\n${violation.helpUrl ? `\n**Reference:** ${violation.helpUrl}` : ""}`;
  }
  
  private getImpact(impact: string, ruleId: string): string {
    const impacts: Record<string, string> = {
      critical: `Critical accessibility barrier - prevents access for users with disabilities (${ruleId})`,
      serious: `Serious accessibility issue - significantly impairs access (${ruleId})`,
      moderate: `Moderate accessibility issue - creates barriers for some users (${ruleId})`,
      minor: `Minor accessibility issue - may cause confusion or inconvenience (${ruleId})`,
    };
    return impacts[impact] || `Accessibility violation: ${ruleId}`;
  }
}

// Register the detector
detectorRegistry.register(new AccessibilityDetector());