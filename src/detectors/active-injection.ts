/**
 * Active Injection Detector
 * Identifies SQL injection, XSS, and command injection points in forms and URL parameters.
 * Returns candidate findings requiring manual active verification.
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export const ActiveInjectionConfigSchema = z.object({
  enabled: z.boolean(),
  test_sql_injection: z.boolean().default(true),
  test_xss: z.boolean().default(true),
  test_command_injection: z.boolean().default(true),
  test_forms: z.boolean().default(true),
  test_url_params: z.boolean().default(true),
  ignore_url_patterns: z.array(z.string()).default([]),
});
export type ActiveInjectionConfig = z.infer<typeof ActiveInjectionConfigSchema>;

const SQLI_PAYLOADS = [
  "' OR '1'='1",
  "' OR 1=1 --",
  "admin' --",
  "' UNION SELECT null, null --",
  "'; DROP TABLE users --",
];

const XSS_PAYLOADS = [
  "<script>alert(1)</script>",
  "\"><img src=x onerror=alert(1)>",
  "';alert(1);//",
  "<svg onload=alert(1)>",
];

const CMDI_PAYLOADS = [
  "; whoami",
  "| whoami",
  "`whoami`",
  "& whoami",
];

const SQLI_ERROR_PATTERNS = [
  /sql syntax/i,
  /mysql_fetch/i,
  /ORA-\d{5}/i,
  /PostgreSQL.*ERROR/i,
  /Warning.*mysqli/i,
  /Unclosed quotation mark/i,
  /syntax error.*at or near/i,
  /quoted string not properly terminated/i,
];

const XSS_REFLECT_PATTERNS = [
  /alert\s*\(\s*1\s*\)/i,
  /<script>alert\(1\)<\/script>/i,
];

export class ActiveInjectionDetector extends BaseDetector<ActiveInjectionConfig> {
  readonly name = "active_injection";
  readonly version = "1.0.0";
  readonly description = "Identifies SQL injection, XSS, and command injection points in forms and URL parameters for manual active testing";
  readonly tags = ["injection", "sql-injection", "xss", "command-injection", "candidate"];
  readonly severities = ["critical", "high", "medium"] as const;

  readonly defaultConfig: ActiveInjectionConfig = {
    enabled: false,
    test_sql_injection: true,
    test_xss: true,
    test_command_injection: true,
    test_forms: true,
    test_url_params: true,
    ignore_url_patterns: [],
  };

  readonly configSchema = ActiveInjectionConfigSchema;

  detect(evidence: EvidenceBundle, config: ActiveInjectionConfig): Finding[] {
    const findings: Finding[] = [];

    if (!config.enabled) return findings;

    const url = evidence.metadata.url;

    if (config.ignore_url_patterns.some(p => url.includes(p))) return findings;

    if (config.test_url_params) {
      const urlParams = this.getUrlParams(url);
      for (const [paramName, paramValue] of urlParams) {
        if (config.test_sql_injection) {
          for (const payload of SQLI_PAYLOADS) {
            findings.push(this.buildParamFinding(evidence, url, paramName, payload, "SQL injection", "critical", SQLI_ERROR_PATTERNS));
          }
        }
        if (config.test_xss) {
          for (const payload of XSS_PAYLOADS) {
            findings.push(this.buildParamFinding(evidence, url, paramName, payload, "Cross-site scripting (XSS)", "high", XSS_REFLECT_PATTERNS));
          }
        }
        if (config.test_command_injection) {
          for (const payload of CMDI_PAYLOADS) {
            findings.push(this.buildParamFinding(evidence, url, paramName, payload, "Command injection", "critical", [/whoami|root:|uid=/i]));
          }
        }
      }
    }

    if (config.test_forms) {
      for (const form of evidence.dom.forms) {
        for (const input of form.inputs) {
          if (input.type === "submit" || input.type === "button") continue;

          if (config.test_sql_injection) {
            for (const payload of SQLI_PAYLOADS) {
              findings.push(this.buildFormFinding(evidence, url, form, input.name, payload, "SQL injection", "critical", SQLI_ERROR_PATTERNS));
            }
          }
          if (config.test_xss) {
            for (const payload of XSS_PAYLOADS) {
              findings.push(this.buildFormFinding(evidence, url, form, input.name, payload, "Cross-site scripting (XSS)", "high", XSS_REFLECT_PATTERNS));
            }
          }
          if (config.test_command_injection) {
            for (const payload of CMDI_PAYLOADS) {
              findings.push(this.buildFormFinding(evidence, url, form, input.name, payload, "Command injection", "critical", [/whoami|root:|uid=/i]));
            }
          }
        }
      }
    }

    return findings;
  }

  private getUrlParams(url: string): [string, string][] {
    try {
      const parsed = new URL(url);
      const params: [string, string][] = [];
      parsed.searchParams.forEach((value, key) => {
        params.push([key, value]);
      });
      return params;
    } catch {
      return [];
    }
  }

  private buildParamFinding(
    evidence: EvidenceBundle,
    url: string,
    paramName: string,
    payload: string,
    vulnType: string,
    severity: Finding["severity"],
    patterns: RegExp[]
  ): Finding {
    const parsed = new URL(url);
    parsed.searchParams.set(paramName, payload);
    const testUrl = parsed.toString();

    const fingerprint = this.generateFingerprint(
      this.name,
      evidence.metadata.normalizedUrl,
      `${vulnType}|param|${paramName}|${payload}`,
      url
    );

    return this.createFinding(evidence, {
      fingerprint,
      detector: this.name,
      severity,
      confidence: "medium",
      title: `Potential ${vulnType} in URL parameter: ${paramName}`,
      description: `The URL parameter "${paramName}" may be vulnerable to ${vulnType}. Test payload: ${payload}\n\nTest URL: ${testUrl}\n\nThis is a candidate finding requiring manual active verification.`,
      url: testUrl,
      normalizedUrl: evidence.metadata.normalizedUrl,
      evidence: {
        domSelectors: [url],
      },
      reproSteps: [
        `Navigate to ${url}`,
        `Modify the "${paramName}" parameter to: ${payload}`,
        "Submit the request and observe the response",
        `Look for signs of ${vulnType.toLowerCase()}`,
      ],
      expectedBehavior: "Input is properly sanitized and payload is not executed or reflected",
      actualBehavior: `Parameter "${paramName}" accepts arbitrary input without visible sanitization`,
      impact: `${vulnType} can lead to data exposure, data modification, or server compromise`,
      remediation: `Implement parameterized queries for SQL, output encoding for XSS, and input validation for command injection.`,
      tags: [...this.tags, vulnType.toLowerCase().replace(/\s+/g, "-"), "candidate"],
      labels: {
        parameter: paramName,
        payload,
        vuln_type: vulnType,
        test_method: "manual_active_testing_required",
      },
    });
  }

  private buildFormFinding(
    evidence: EvidenceBundle,
    url: string,
    form: { action: string; method: string; inputs: Array<{ name: string; type: string; required: boolean }> },
    inputName: string,
    payload: string,
    vulnType: string,
    severity: Finding["severity"],
    patterns: RegExp[]
  ): Finding {
    const fingerprint = this.generateFingerprint(
      this.name,
      evidence.metadata.normalizedUrl,
      `${vulnType}|form|${form.action}|${inputName}|${payload}`,
      url
    );

    return this.createFinding(evidence, {
      fingerprint,
      detector: this.name,
      severity,
      confidence: "medium",
      title: `Potential ${vulnType} in form field: ${inputName}`,
      description: `The form field "${inputName}" on action "${form.action}" may be vulnerable to ${vulnType}. Test payload: ${payload}\n\nForm action: ${form.action}\nForm method: ${form.method}\n\nThis is a candidate finding requiring manual active verification.`,
      url: form.action || url,
      normalizedUrl: evidence.metadata.normalizedUrl,
      evidence: {
        domSelectors: [`form[action="${form.action}"] input[name="${inputName}"]`],
      },
      reproSteps: [
        `Navigate to ${url}`,
        `Find the form with action "${form.action}"`,
        `Enter "${payload}" into the "${inputName}" field`,
        "Submit the form and observe the response",
        `Look for signs of ${vulnType.toLowerCase()}`,
      ],
      expectedBehavior: "Input is properly sanitized and payload is not executed",
      actualBehavior: `Form field "${inputName}" accepts arbitrary input`,
      impact: `${vulnType} in form input can lead to data exposure, data modification, or server compromise`,
      remediation: `Implement parameterized queries for SQL, output encoding for XSS, and strict input validation for command injection.`,
      tags: [...this.tags, vulnType.toLowerCase().replace(/\s+/g, "-"), "form", "candidate"],
      labels: {
        parameter: inputName,
        payload,
        vuln_type: vulnType,
        form_action: form.action,
        test_method: "manual_active_testing_required",
      },
    });
  }
}

detectorRegistry.register(new ActiveInjectionDetector());
