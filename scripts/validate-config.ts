import { loadConfig } from "../src/config/loader.js";

const configFlag = process.argv.indexOf("--config");
const configName = configFlag >= 0 ? process.argv[configFlag + 1] : undefined;

if (!configName) {
  console.error("Usage: npm run config:validate -- --config <name-or-path>");
  process.exitCode = 2;
} else {
  try {
    const config = loadConfig(configName);
    console.log(`Configuration is valid: ${config.metadata.name} v${config.metadata.version}`);
  } catch (error) {
    console.error(`Configuration validation failed: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
