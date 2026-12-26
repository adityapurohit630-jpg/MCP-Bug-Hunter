/**
 * GitHub Code Scanner Utility
 * Fetches repository files from the GitHub API and scans them for security vulnerabilities.
 */

import * as z from "zod";
import type { Finding } from "../core/types.js";
import { v4 as uuidv4 } from "uuid";
import { createHash } from "crypto";

const zod = z as any;

export const GitHubCodeScanConfigSchema = zod.object({
  repo: zod.string(),
  branch: zod.string().default("main"),
  token: zod.string().optional(),
  max_files: zod.number().default(50),
  file_extensions: zod.array(zod.string()).default([".js", ".ts", ".tsx", ".jsx", ".py", ".php", ".rb", ".go", ".java", ".cs"]),
});
export type GitHubCodeScanConfig = z.infer<typeof GitHubCodeScanConfigSchema>;

const VULN_PATTERNS: {
  id: string;
  name: string;
  pattern: RegExp;
  severity: "critical" | "high" | "medium" | "low" | "info";
  tags: string[];
}[] = [
  {
    id: "hardcoded-secret",
    name: "Hardcoded Secret",
    pattern: /(api[_-]?key|secret|password|token|auth[_-]?key|access[_-]?token)\s*[:=]\s*["'][^"']{3,}["']/i,
    severity: "high" as const,
    tags: ["hardcoded-secret", "credentials", "code"],
  },
  {
    id: "sql-injection",
    name: "Possible SQL Injection",
    pattern: /(query|execute|exec)\s*\(.*["'`].*\+.*["'`]\)/i,
    severity: "critical" as const,
    tags: ["sql-injection", "injection", "code"],
  },
  {
    id: "command-injection",
    name: "Possible Command Injection",
    pattern: /(exec|spawn|system|shell_exec|passthru|eval)\s*\(.*\+/i,
    severity: "critical" as const,
    tags: ["command-injection", "injection", "code"],
  },
  {
    id: "xss-dangerous-html",
    name: "Dangerous InnerHTML Assignment",
    pattern: /\.innerHTML\s*=/i,
    severity: "high" as const,
    tags: ["xss", "dom-xss", "code"],
  },
  {
    id: "dangerous-eval",
    name: "Dangerous eval() Usage",
    pattern: /\beval\s*\(/i,
    severity: "high" as const,
    tags: ["code-injection", "eval", "code"],
  },
  {
    id: "insecure-random",
    name: "Insecure Random Number",
    pattern: /\bMath\.random\(\)/i,
    severity: "medium" as const,
    tags: ["weak-cryptography", "code"],
  },
  {
    id: "disabled-security",
    name: "Disabled Security Check",
    pattern: /(verify_ssl|verify|check_certificate)\s*[:=]\s*false/i,
    severity: "medium" as const,
    tags: ["security-misconfiguration", "code"],
  },
  {
    id: "path-traversal",
    name: "Possible Path Traversal",
    pattern: /(readFile|open|sendFile|file_get_contents)\s*\(.*\+/i,
    severity: "high" as const,
    tags: ["path-traversal", "code"],
  },
];

export interface CodeVulnMatch {
  ruleId: string;
  ruleName: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  line: number;
  column: number;
  match: string;
  context: string;
  tags: string[];
}

/**
 * Scan code content for vulnerability patterns.
 */
export function scanCodeForVulns(content: string, filePath: string): CodeVulnMatch[] {
  const matches: CodeVulnMatch[] = [];
  const lines = content.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const rule of VULN_PATTERNS) {
      const match = rule.pattern.exec(line);
      if (match) {
        matches.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          line: i + 1,
          column: match.index + 1,
          match: match[0],
          context: line.trim().slice(0, 200),
          tags: rule.tags,
        });
      }
    }
  }

  return matches;
}

/**
 * Convert code vuln matches to Finding objects.
 */
export function codeMatchesToFindings(
  matches: CodeVulnMatch[],
  filePath: string,
  repo: string,
  branch: string
): Finding[] {
  return matches.map((m) => {
    const fingerprint = createHash("sha256")
      .update(`${m.ruleId}|${filePath}|${m.line}|${m.match}`)
      .digest("hex")
      .slice(0, 16);

    return {
      id: uuidv4(),
      fingerprint,
      detector: "code_analysis",
      detectorVersion: "1.0.0",
      severity: m.severity,
      confidence: "medium",
      title: `Potential ${m.ruleName} in ${filePath}`,
      description: `${m.ruleName} detected at line ${m.line} of ${filePath}.\n\nMatched pattern: ${m.match}\nContext: ${m.context}\n\nRepository: ${repo}@${branch}\n\nThis is a candidate finding requiring manual verification and a working proof of concept.`,
      url: `https://github.com/${repo}/blob/${branch}/${filePath}#L${m.line}`,
      normalizedUrl: `https://github.com/${repo}/blob/${branch}/${filePath}`,
      evidence: {
        domSelectors: [filePath],
      },
      reproSteps: [
        `Open ${filePath} in the repository`,
        `Go to line ${m.line}`,
        `Review the code: ${m.context}`,
        "Verify the vulnerability is exploitable in context",
        "Write a working proof of concept",
      ],
      expectedBehavior: "Code does not contain insecure patterns",
      actualBehavior: `Found ${m.match} at line ${m.line}`,
      impact: `${m.ruleName} can lead to security compromise depending on context`,
      remediation: `Review and fix the ${m.ruleName.toLowerCase()} at ${filePath}:${m.line}`,
      tags: [...m.tags, "code-analysis", "candidate"],
      labels: {
        rule_id: m.ruleId,
        file_path: filePath,
        line: String(m.line),
        repo,
        branch,
        test_method: "manual_verification_required",
      },
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
  });
}
