/**
 * Configuration loader with extends support
 * Loads YAML configs, resolves extends chain, deep merges, validates with Zod
 */

import { readFileSync } from "fs";
import { resolve, dirname, join } from "path";
import { fileURLToPath } from "url";
import { parse as parseYaml } from "yaml";
import deepmerge from "deepmerge";
import { existsSync, readdirSync } from "fs";
import { HackathonConfigSchema, RawConfigFileSchema, type HackathonConfig, type RawConfigFile } from "./schema.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

/**
 * Config cache to avoid re-reading files
 */
const configCache = new Map<string, HackathonConfig>();

/**
 * Deep merge array-aware (replace arrays instead of concatenating)
 */
function mergeArrays<T>(target: T[], source: T[]): T[] {
  return source;
}

const mergeOptions = {
  arrayMerge: mergeArrays,
  isMergeableObject: (value: unknown) => {
    if (Array.isArray(value)) return false;
    return value !== null && typeof value === "object" && !Array.isArray(value);
  },
};

/**
 * Resolve template variables in config values
 */
function resolveTemplates(config: unknown, variables: Record<string, string>): unknown {
  if (typeof config === "string") {
    return config.replace(/\$\{(\w+)\}/g, (_, key) => variables[key] || "");
  }
  if (Array.isArray(config)) {
    return config.map(item => resolveTemplates(item, variables));
  }
  if (config !== null && typeof config === "object") {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(config)) {
      result[key] = resolveTemplates(value, variables);
    }
    return result;
  }
  return config;
}

/**
 * Load a single config file (raw, no extends resolution)
 */
function loadRawConfig(configPath: string): RawConfigFile {
  const absolutePath = resolve(configPath);
  const content = readFileSync(absolutePath, "utf-8");
  const parsed = parseYaml(content);
  
  const result = RawConfigFileSchema.safeParse(parsed);
  if (!result.success) {
    throw new Error(`Invalid config in ${absolutePath}: ${result.error.message}`);
  }
  return result.data;
}

/**
 * Recursively resolve extends chain and merge configs
 */
function resolveConfig(configPath: string, visited = new Set<string>()): HackathonConfig {
  const absolutePath = resolve(configPath);
  
  // Check cache
  if (configCache.has(absolutePath)) {
    return configCache.get(absolutePath)!;
  }
  
  // Detect circular extends
  if (visited.has(absolutePath)) {
    throw new Error(`Circular extends detected: ${absolutePath}`);
  }
  visited.add(absolutePath);
  
  // Load raw config
  const raw = loadRawConfig(absolutePath);
  
  // Start with base config if extends specified
  let merged: RawConfigFile = { ...raw };
  
  if (raw.extends) {
    // Resolve extends path relative to current config
    const configuredBasePath = join(dirname(absolutePath), raw.extends);
    const extendsPath = /\.(ya?ml)$/.test(configuredBasePath)
      ? configuredBasePath
      : `${configuredBasePath}.yaml`;
    const baseConfig = resolveConfig(extendsPath, visited);
    // Convert base HackathonConfig back to RawConfigFile for merging
    merged = deepmerge(baseConfig as unknown as RawConfigFile, raw, mergeOptions);
  }
  
  // Remove extends key before final validation
  const { extends: _, ...finalRaw } = merged;
  
  // Apply template variables
  const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
  const variables = {
    hackathon: (finalRaw.metadata as any)?.name || "unknown",
    timestamp,
    date: new Date().toISOString().split("T")[0],
  };
  
  const resolved = resolveTemplates(finalRaw, variables) as RawConfigFile;
  
  // Validate final merged config
  const result = HackathonConfigSchema.safeParse(resolved);
  if (!result.success) {
    throw new Error(`Config validation failed for ${absolutePath}: ${result.error.message}`);
  }
  
  const config = result.data;
  configCache.set(absolutePath, config);
  return config;
}

/**
 * Load and validate a hackathon config by name or path
 * @param configName - Config name (e.g., "wolt-bounty") or path to YAML file
 * @param configDir - Directory to search for named configs (default: ./configs)
 */
export function loadConfig(configName: string, configDir = "./configs"): HackathonConfig {
  // If it looks like a path, use it directly
  let configPath: string;
  if (configName.includes("/") || configName.includes("\\") || configName.endsWith(".yaml") || configName.endsWith(".yml")) {
    configPath = resolve(configName);
  } else {
    // Otherwise look in configDir
    configPath = resolve(configDir, `${configName}.yaml`);
  }
  
  return resolveConfig(configPath);
}

/**
 * List available config names in the config directory
 */
export function listConfigs(configDir = "./configs"): string[] {
  const absoluteDir = resolve(configDir);
  
  if (!existsSync(absoluteDir)) {
    return [];
  }
  
  return readdirSync(absoluteDir)
    .filter((f: string) => f.endsWith(".yaml") || f.endsWith(".yml"))
    .map((f: string) => f.replace(/\.ya?ml$/, ""));
}

/**
 * Clear config cache (useful for testing)
 */
export function clearConfigCache(): void {
  configCache.clear();
}

/**
 * Get the base config (without any extends)
 */
export function getBaseConfig(configDir = "./configs"): HackathonConfig {
  return loadConfig("base", configDir);
}