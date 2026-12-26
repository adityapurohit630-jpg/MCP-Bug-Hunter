/**
 * Detector framework - base types and registry
 */

import type { Detector, DetectorConfig, Finding, EvidenceBundle } from "../core/types.js";
import { createLogger } from "../utils/logger.js";
import { createHash } from "crypto";
import { v4 as uuidv4 } from "uuid";
import { logError } from "../utils/logger.js";

const logger = createLogger("detectors");

/**
 * Base detector class with common functionality
 */
export abstract class BaseDetector<T extends DetectorConfig = DetectorConfig> implements Detector {
  abstract readonly name: string;
  abstract readonly version: string;
  abstract readonly description: string;
  abstract readonly tags: string[];
  abstract readonly severities: readonly ("critical" | "high" | "medium" | "low" | "info")[];
  abstract readonly defaultConfig: T;
  abstract readonly configSchema: import("zod").ZodSchema<any>;
  
  /**
   * Main detection method - override in subclasses
   */
  abstract detect(evidence: EvidenceBundle, config: T): Finding[] | Promise<Finding[]>;
  
  /**
   * Validate and merge config with defaults
   */
  protected getConfig(config?: Partial<T>): T {
    const merged = { ...this.defaultConfig, ...config };
    const result = this.configSchema.safeParse(merged);
    if (!result.success) {
      logger.warn(`Invalid config for ${this.name}: ${result.error.message}`);
      return this.defaultConfig;
    }
    return result.data as T;
  }
  
  /**
   * Generate a stable fingerprint for deduplication
   */
  protected generateFingerprint(
    detector: string,
    url: string,
    message: string,
    selector?: string
  ): string {
    const normalized = `${detector}|${url}|${message}|${selector || ""}`;
    return createHash("sha256").update(normalized).digest("hex").slice(0, 16);
  }
  
  /**
   * Create a finding with common fields
   */
  protected createFinding(
    evidence: EvidenceBundle,
    overrides: Partial<Finding> & { fingerprint: string; detector: string; severity: "critical" | "high" | "medium" | "low" | "info" }
  ): Finding {
    return {
      id: uuidv4(),
      fingerprint: overrides.fingerprint,
      detector: overrides.detector,
      detectorVersion: this.version,
      severity: overrides.severity,
      confidence: overrides.confidence || "medium",
      title: overrides.title ?? "",
      description: overrides.description ?? "",
      url: overrides.url || evidence.metadata.url,
      normalizedUrl: overrides.normalizedUrl || evidence.metadata.normalizedUrl,
      evidence: overrides.evidence || {},
      reproSteps: overrides.reproSteps || [],
      expectedBehavior: overrides.expectedBehavior,
      actualBehavior: overrides.actualBehavior,
      impact: overrides.impact,
      remediation: overrides.remediation,
      tags: overrides.tags || this.tags,
      labels: overrides.labels || {},
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
  }
}

/**
 * Detector registry - manages all available detectors
 */
export class DetectorRegistry {
  private detectors = new Map<string, Detector>();
  
  register(detector: Detector): void {
    if (this.detectors.has(detector.name)) {
      logger.warn(`Detector ${detector.name} already registered, replacing`);
    }
    this.detectors.set(detector.name, detector);
    logger.debug(`Registered detector: ${detector.name} v${detector.version}`);
  }
  
  get(name: string): Detector | undefined {
    return this.detectors.get(name);
  }
  
  getAll(): Detector[] {
    return Array.from(this.detectors.values());
  }
  
  getEnabled(config: Record<string, DetectorConfig>): Detector[] {
    return this.getAll().filter(d => {
      const detectorConfig = config[d.name];
      return detectorConfig?.enabled ?? true;
    });
  }
  
  getByTag(tag: string): Detector[] {
    return this.getAll().filter(d => d.tags.includes(tag));
  }
  
  getBySeverity(severity: "critical" | "high" | "medium" | "low" | "info"): Detector[] {
    return this.getAll().filter(d => d.severities.includes(severity));
  }
}

// Global registry instance
export const detectorRegistry = new DetectorRegistry();

/**
 * Run all enabled detectors on evidence
 */
export async function runDetectors(
  evidence: EvidenceBundle,
  detectors: Detector[],
  detectorConfigs: Record<string, DetectorConfig>
): Promise<Finding[]> {
  const allFindings: Finding[] = [];
  
  for (const detector of detectors) {
    const config = detectorConfigs[detector.name] || detector.defaultConfig;
    
    if (config.enabled === false) {
      logger.debug(`Skipping disabled detector: ${detector.name}`);
      continue;
    }
    
    try {
      logger.debug(`Running detector: ${detector.name}`);
      const findings = await detector.detect(evidence, config);
      allFindings.push(...findings);
      logger.debug(`Detector ${detector.name} found ${findings.length} findings`);
    } catch (error) {
      logError(`Detector ${detector.name} failed`, error);
    }
  }
  
  return allFindings;
}