/**
 * Code Analysis Detector
 * Detects security vulnerabilities in source code patterns.
 * Results are candidates requiring manual verification and working proof of concept.
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";
import { scanCodeForVulns, codeMatchesToFindings } from "../core/github-scanner.js";

export const CodeAnalysisConfigSchema = z.object({
  enabled: z.boolean(),
  scan_inline_scripts: z.boolean().default(true),
  scan_external_scripts: z.boolean().default(true),
  ignore_url_patterns: z.array(z.string()).default([]),
});
export type CodeAnalysisConfig = z.infer<typeof CodeAnalysisConfigSchema>;

export class CodeAnalysisDetector extends BaseDetector<CodeAnalysisConfig> {
  readonly name = "code_analysis";
  readonly version = "1.0.0";
  readonly description = "Detects security vulnerabilities in source code patterns";
  readonly tags = ["code-analysis", "static-analysis", "candidate"];
  readonly severities = ["critical", "high", "medium"] as const;

  readonly defaultConfig: CodeAnalysisConfig = {
    enabled: false,
    scan_inline_scripts: true,
    scan_external_scripts: true,
    ignore_url_patterns: [],
  };

  readonly configSchema = CodeAnalysisConfigSchema;

  detect(evidence: EvidenceBundle, config: CodeAnalysisConfig): Finding[] {
    const findings: Finding[] = [];

    if (!config.enabled) return findings;

    const url = evidence.metadata.url;

    if (config.ignore_url_patterns.some(p => url.includes(p))) return findings;

    // Scan inline scripts from the DOM
    // Note: EvidenceBundle doesn't directly expose inline script content yet.
    // This detector is designed to work with code fetched via the GitHub scanner tool.
    // For now, return empty findings from passive page scans.
    // Active code scanning is done via the scan_github_repo tool.

    return findings;
  }
}

detectorRegistry.register(new CodeAnalysisDetector());
