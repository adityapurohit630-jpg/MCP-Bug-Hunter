import { describe, expect, it } from "vitest";
import type { ScopeConfig, CrawlerConfig } from "../config/schema.js";
import { isUrlInScope, resolveCrawlerOptions } from "./session.js";

const scope: ScopeConfig = {
  allowed_domains: ["example.com", "*.example.com"],
  excluded_paths: ["/admin/*", "/user.profile"],
  required_headers: {},
};

describe("isUrlInScope", () => {
  it("allows exact and wildcard subdomains but rejects lookalike domains", () => {
    expect(isUrlInScope("https://example.com/home", scope)).toBe(true);
    expect(isUrlInScope("https://shop.example.com/home", scope)).toBe(true);
    expect(isUrlInScope("https://notexample.com/home", scope)).toBe(false);
  });

  it("rejects excluded paths and non-web protocols", () => {
    expect(isUrlInScope("https://example.com/admin/settings", scope)).toBe(false);
    expect(isUrlInScope("https://example.com/user.profile", scope)).toBe(false);
    expect(isUrlInScope("file:///C:/private/page.html", scope)).toBe(false);
  });
});

describe("resolveCrawlerOptions", () => {
  const config: CrawlerConfig = {
    max_pages: 20,
    max_depth: 2,
    delay_ms: 1500,
    respect_robots_txt: true,
    stay_in_scope: true,
  };

  it("caps page count and depth while preserving the configured minimum delay", () => {
    expect(resolveCrawlerOptions(config, { maxPages: 100, maxDepth: 8, delayMs: 200 })).toEqual({
      maxPages: 20,
      maxDepth: 2,
      delayMs: 1500,
    });
  });

  it("permits stricter limits and a longer delay", () => {
    expect(resolveCrawlerOptions(config, { maxPages: 5, maxDepth: 1, delayMs: 3000 })).toEqual({
      maxPages: 5,
      maxDepth: 1,
      delayMs: 3000,
    });
  });
});
