/**
 * Open Redirect Detector
 * Identifies parameters that may be vulnerable to open redirect attacks
 * by testing with external URLs and analyzing responses.
 */

import { z } from "zod";
import type { EvidenceBundle, Finding, DetectorConfig } from "../core/types.js";
import { BaseDetector, detectorRegistry } from "./index.js";

export const OpenRedirectConfigSchema = z.object({
  enabled: z.boolean(),
  test_redirect_params: z.boolean().default(true),
  test_forms: z.boolean().default(true),
  redirect_payloads: z.array(z.string()).default([
    "https://evil.com",
    "http://evil.com",
    "//evil.com",
    "https://google.com",
  ]),
  ignore_url_patterns: z.array(z.string()).default([]),
});
export type OpenRedirectConfig = z.infer<typeof OpenRedirectConfigSchema>;

const REDIRECT_PARAM_NAMES = [
  "url", "redirect", "redirect_uri", "return", "return_to", "returnUrl",
  "next", "goto", "target", "destination", "redirect_to", "out",
  "open", "checkout_url", "continue", "callback", "cb",
];

export class OpenRedirectDetector extends BaseDetector<OpenRedirectConfig> {
  readonly name = "open_redirect";
  readonly version = "1.0.0";
  readonly description = "Identifies open redirect vulnerabilities in URL parameters and form actions";
  readonly tags = ["open-redirect", "redirect", "candidate", "web"];
  readonly severities = ["medium", "high"] as const;

  readonly defaultConfig: OpenRedirectConfig = {
    enabled: false,
    test_redirect_params: true,
    test_forms: true,
    redirect_payloads: [
      "https://evil.com",
      "http://evil.com",
      "//evil.com",
    ],
    ignore_url_patterns: [],
  };

  readonly configSchema = OpenRedirectConfigSchema;

  detect(evidence: EvidenceBundle, config: OpenRedirectConfig): Finding[] {
    const findings: Finding[] = [];

    if (!config.enabled) return findings;

    const url = evidence.metadata.url;

    if (config.ignore_url_patterns.some(p => url.includes(p))) return findings;

    if (config.test_redirect_params) {
      const urlParams = this.getUrlParams(url);
      for (const [paramName, paramValue] of urlParams) {
        if (this.isRedirectParameter(paramName)) {
          for (const payload of config.redirect_payloads) {
            findings.push(this.buildRedirectParamFinding(evidence, url, paramName, payload));
          }
        }
      }
    }

    if (config.test_forms) {
      for (const form of evidence.dom.forms) {
        if (this.isRedirectForm(form)) {
          for (const payload of config.redirect_payloads) {
            findings.push(this.buildRedirectFormFinding(evidence, url, form, payload));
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

  private isRedirectParameter(paramName: string): boolean {
    const lower = paramName.toLowerCase();
    return REDIRECT_PARAM_NAMES.some(name => lower.includes(name) || lower === name);
  }

  private isRedirectForm(form: EvidenceBundle["dom"]["forms"][0]): boolean {
    const action = form.action.toLowerCase();
    const hasRedirectField = form.inputs.some(input =>
      REDIRECT_PARAM_NAMES.some(name =>
        input.name.toLowerCase().includes(name) || input.name.toLowerCase() === name
      )
    );
    return hasRedirectField;
  }

  private buildRedirectParamFinding(
    evidence: EvidenceBundle,
    url: string,
    paramName: string,
    payload: string
  ): Finding {
    const parsed = new URL(url);
    parsed.searchParams.set(paramName, payload);
    const testUrl = parsed.toString();

    const fingerprint = this.generateFingerprint(
      this.name,
      evidence.metadata.normalizedUrl,
      `open-redirect|param|${paramName}|${payload}`,
      url
    );

    return this.createFinding(evidence, {
      fingerprint,
      detector: this.name,
      severity: "medium",
      confidence: "medium",
      title: `Potential open redirect in URL parameter: ${paramName}`,
      description: `The URL parameter "${paramName}" may be vulnerable to open redirect. Test payload: ${payload}\n\nTest URL: ${testUrl}\n\nThis is a candidate finding requiring manual active verification.`,
      url: testUrl,
      normalizedUrl: evidence.metadata.normalizedUrl,
      evidence: {
        domSelectors: [url],
      },
      reproSteps: [
        `Navigate to ${url}`,
        `Change the "${paramName}" parameter to: ${payload}`,
        "Submit the request",
        "Verify if the application redirects to the external URL",
      ],
      expectedBehavior: "Application only redirects to internal, trusted URLs",
      actualBehavior: `Parameter "${paramName}" accepts external URLs without validation`,
      impact: "Open redirect can be used for phishing attacks, stealing credentials, or bypassing security controls",
      remediation: "Implement an allowlist of trusted redirect URLs. Validate and sanitize all redirect parameters. Use relative paths or internal identifiers instead of full URLs.",
      tags: [...this.tags, "candidate"],
      labels: {
        parameter: paramName,
        payload,
        vuln_type: "open-redirect",
        test_method: "manual_active_testing_required",
      },
    });
  }

  private buildRedirectFormFinding(
    evidence: EvidenceBundle,
    url: string,
    form: EvidenceBundle["dom"]["forms"][0],
    payload: string
  ): Finding {
    const redirectField = form.inputs.find(input =>
      REDIRECT_PARAM_NAMES.some(name =>
        input.name.toLowerCase().includes(name) || input.name.toLowerCase() === name
      )
    );
    const fieldName = redirectField?.name || "unknown";

    const fingerprint = this.generateFingerprint(
      this.name,
      evidence.metadata.normalizedUrl,
      `open-redirect|form|${form.action}|${fieldName}|${payload}`,
      url
    );

    return this.createFinding(evidence, {
      fingerprint,
      detector: this.name,
      severity: "medium",
      confidence: "medium",
      title: `Potential open redirect in form field: ${fieldName}`,
      description: `The form field "${fieldName}" on action "${form.action}" may be vulnerable to open redirect. Test payload: ${payload}\n\nForm action: ${form.action}\nForm method: ${form.method}\n\nThis is a candidate finding requiring manual active verification.`,
      url: form.action || url,
      normalizedUrl: evidence.metadata.normalizedUrl,
      evidence: {
        domSelectors: [`form[action="${form.action}"] input[name="${fieldName}"]`],
      },
      reproSteps: [
        `Navigate to ${url}`,
        `Find the form with action "${form.action}"`,
        `Enter "${payload}" into the "${fieldName}" field`,
        "Submit the form",
        "Verify if the application redirects to the external URL",
      ],
      expectedBehavior: "Application only redirects to internal, trusted URLs",
      actualBehavior: `Form field "${fieldName}" accepts external URLs without validation`,
      impact: "Open redirect can be used for phishing attacks, stealing credentials, or bypassing security controls",
      remediation: "Implement an allowlist of trusted redirect URLs. Validate and sanitize all redirect parameters.",
      tags: [...this.tags, "form", "candidate"],
      labels: {
        parameter: fieldName,
        payload,
        vuln_type: "open-redirect",
        form_action: form.action,
        test_method: "manual_active_testing_required",
      },
    });
  }
}

detectorRegistry.register(new OpenRedirectDetector());
