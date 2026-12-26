import { describe, expect, it } from "vitest";
import type { ScanResult } from "./types.js";
import { createReport } from "./dedupe.js";

describe("createReport", () => {
  it("uses scan durations when calculating report completion time", () => {
    const scan = {
      scanId: "scan",
      url: "https://example.com",
      normalizedUrl: "https://example.com",
      timestamp: 1000,
      durationMs: 250,
      evidence: {},
      findings: [],
      errors: [],
    } as ScanResult;

    const report = createReport("example", "config-hash", [scan], {
      enabled: true,
      groupByFingerprint: true,
    });

    expect(report.startedAt).toBe(1000);
    expect(report.completedAt).toBe(1250);
  });

  it("creates valid timestamps when a crawl completes without a successful scan", () => {
    const report = createReport("example", "config-hash", [], {
      enabled: true,
      groupByFingerprint: true,
    });

    expect(Number.isFinite(report.startedAt)).toBe(true);
    expect(report.completedAt).toBe(report.startedAt);
  });
});
