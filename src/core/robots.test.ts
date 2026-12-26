import { describe, expect, it } from "vitest";
import { evaluateRobotsRules, isUrlInScope } from "./session.js";

const scope = {
  allowed_domains: ["wolt.com", "*.wolt.com"],
  excluded_paths: ["/admin/*", "/api/internal/*"],
  required_headers: {},
};

describe("isUrlInScope - out-of-scope blocking", () => {
  it("blocks completely different domain", () => {
    expect(isUrlInScope("https://evil.com/home", scope)).toBe(false);
  });

  it("blocks subdomain not in wildcard", () => {
    expect(isUrlInScope("https://notwolt.com/home", scope)).toBe(false);
  });

  it("allows wildcard subdomain", () => {
    expect(isUrlInScope("https://shop.wolt.com/home", scope)).toBe(true);
  });

  it("allows exact domain", () => {
    expect(isUrlInScope("https://wolt.com/home", scope)).toBe(true);
  });

  it("blocks excluded paths", () => {
    expect(isUrlInScope("https://wolt.com/admin/settings", scope)).toBe(false);
    expect(isUrlInScope("https://wolt.com/api/internal/users", scope)).toBe(false);
  });

  it("blocks non-web protocols", () => {
    expect(isUrlInScope("file:///C:/private/page.html", scope)).toBe(false);
    expect(isUrlInScope("ftp://wolt.com/file", scope)).toBe(false);
  });

  it("blocks out-of-scope redirect target (simulated)", () => {
    // Simulating a redirect to an out-of-scope URL
    const redirectUrl = "https://evil.com/redirect-target";
    expect(isUrlInScope(redirectUrl, scope)).toBe(false);
  });
});

describe("evaluateRobotsRules", () => {
  it("allows all when no disallow rules", () => {
    const content = "User-agent: *\n";
    expect(evaluateRobotsRules(content, "https://wolt.com/page")).toBe(true);
  });

  it("blocks disallowed path", () => {
    const content = "User-agent: *\nDisallow: /private/\n";
    expect(evaluateRobotsRules(content, "https://wolt.com/private/data")).toBe(false);
    expect(evaluateRobotsRules(content, "https://wolt.com/public")).toBe(true);
  });

  it("blocks disallowed root", () => {
    const content = "User-agent: *\nDisallow: /\n";
    expect(evaluateRobotsRules(content, "https://wolt.com/anything")).toBe(false);
  });

  it("allows specific user-agent when wildcard disallows", () => {
    const content = "User-agent: *\nDisallow: /secret/\nUser-agent: bug-hunter\nAllow: /secret/\n";
    expect(evaluateRobotsRules(content, "https://wolt.com/secret/data")).toBe(true);
  });

  it("ignores comments and empty lines", () => {
    const content = "# This is a comment\n\nUser-agent: *\nDisallow: /hidden/\n";
    expect(evaluateRobotsRules(content, "https://wolt.com/hidden/page")).toBe(false);
  });

  it("allows when robots.txt is empty", () => {
    const content = "";
    expect(evaluateRobotsRules(content, "https://wolt.com/page")).toBe(true);
  });
});