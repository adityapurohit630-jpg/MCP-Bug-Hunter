/**
 * Zod schemas for configuration validation
 * Single source of truth for config structure
 */

import { z } from "zod";

/**
 * Base schemas for each config section
 */
export const BrowserConfigSchema = z.object({
  default_mode: z.enum(["launch", "attach"]).default("launch"),
  attach_port: z.number().int().min(1).max(65535).default(9222),
  headless: z.boolean().default(false),
  viewport: z.object({
    width: z.number().int().positive().default(1280),
    height: z.number().int().positive().default(720),
  }),
  user_data_dir: z.string().nullable().default(null),
});

export const CrawlerConfigSchema = z.object({
  max_pages: z.number().int().positive().default(50),
  max_depth: z.number().int().min(0).default(3),
  delay_ms: z.number().int().min(0).default(1000),
  respect_robots_txt: z.boolean().default(true),
  stay_in_scope: z.boolean().default(true),
});

export const ScopeConfigSchema = z.object({
  allowed_domains: z.array(z.string()).default([]),
  excluded_paths: z.array(z.string()).default([]),
  required_headers: z.record(z.string(), z.string()).default({}),
});

export const SeverityConfigSchema = z.object({
  levels: z.array(z.enum(["critical", "high", "medium", "low", "info"])).default(["critical", "high", "medium", "low", "info"]),
  labels: z.record(z.enum(["critical", "high", "medium", "low", "info"]), z.string()).default({
    critical: "P0",
    high: "P1",
    medium: "P2",
    low: "P3",
    info: "P4",
  }),
});

export const DetectorConfigSchema = z.object({
  enabled: z.boolean().default(true),
}).passthrough(); // Allow additional detector-specific fields

export const DetectorsConfigSchema = z.record(z.string(), DetectorConfigSchema).default({});

export const ReportingConfigSchema = z.object({
  format: z.enum(["markdown", "json", "both"]).default("markdown"),
  output_dir: z.string().default("./reports/${hackathon}/${timestamp}"),
  include_screenshots: z.boolean().default(true),
  include_har: z.boolean().default(true),
  include_console: z.boolean().default(true),
  include_network: z.boolean().default(true),
  template: z.string().default("default"),
});

export const DedupeConfigSchema = z.object({
  enabled: z.boolean().default(true),
  group_by_fingerprint: z.boolean().default(true),
});

export const MCPConfigSchema = z.object({
  server_name: z.string().default("bug-hunter"),
  server_version: z.string().default("1.0.0"),
  max_tool_output_chars: z.number().int().positive().default(8000),
});

export const TestAccountsSchema = z.object({
  consumer: z.object({
    user_id: z.string(),
    email_template: z.string(),
  }).optional(),
  venue: z.object({
    venue_id: z.string(),
    test_venue_url: z.string().url(),
  }).optional(),
}).optional();

export const RulesOfEngagementSchema = z.object({
  prohibited: z.array(z.string()).default([]),
  allowed: z.array(z.string()).default([]),
  submission: z.object({
    one_vuln_per_report: z.boolean().default(true),
    max_words: z.number().int().positive().default(400),
    require_repro_steps: z.boolean().default(true),
    first_report_wins: z.boolean().default(true),
  }),
}).optional();

export const MetadataSchema = z.object({
  name: z.string(),
  version: z.string().default("1.0"),
  description: z.string().default(""),
  hackerone_username: z.string().optional(),
});

/**
 * Full hackathon config schema (without extends)
 */
export const HackathonConfigSchema = z.object({
  extends: z.string().optional(),
  metadata: MetadataSchema,
  browser: BrowserConfigSchema,
  crawler: CrawlerConfigSchema,
  scope: ScopeConfigSchema,
  severity: SeverityConfigSchema,
  detectors: DetectorsConfigSchema,
  reporting: ReportingConfigSchema,
  dedupe: DedupeConfigSchema,
  mcp: MCPConfigSchema,
  test_accounts: TestAccountsSchema,
  rules_of_engagement: RulesOfEngagementSchema,
});

/**
 * Type inference from schema
 */
export type BrowserConfig = z.infer<typeof BrowserConfigSchema>;
export type CrawlerConfig = z.infer<typeof CrawlerConfigSchema>;
export type ScopeConfig = z.infer<typeof ScopeConfigSchema>;
export type SeverityConfig = z.infer<typeof SeverityConfigSchema>;
export type DetectorConfig = z.infer<typeof DetectorConfigSchema>;
export type DetectorsConfig = z.infer<typeof DetectorsConfigSchema>;
export type ReportingConfig = z.infer<typeof ReportingConfigSchema>;
export type DedupeConfig = z.infer<typeof DedupeConfigSchema>;
export type MCPConfig = z.infer<typeof MCPConfigSchema>;
export type TestAccountsConfig = z.infer<typeof TestAccountsSchema>;
export type RulesOfEngagementConfig = z.infer<typeof RulesOfEngagementSchema>;
export type MetadataConfig = z.infer<typeof MetadataSchema>;
export type HackathonConfig = z.infer<typeof HackathonConfigSchema>;

/**
 * Raw config file schema (allows extends)
 */
export const RawConfigFileSchema = z.object({
  extends: z.string().optional(),
  metadata: MetadataSchema.optional(),
  browser: BrowserConfigSchema.partial().optional(),
  crawler: CrawlerConfigSchema.partial().optional(),
  scope: ScopeConfigSchema.partial().optional(),
  severity: SeverityConfigSchema.partial().optional(),
  detectors: z.record(z.string(), DetectorConfigSchema.partial()).optional(),
  reporting: ReportingConfigSchema.partial().optional(),
  dedupe: DedupeConfigSchema.partial().optional(),
  mcp: MCPConfigSchema.partial().optional(),
  test_accounts: TestAccountsSchema,
  rules_of_engagement: RulesOfEngagementSchema,
});
export type RawConfigFile = z.infer<typeof RawConfigFileSchema>;