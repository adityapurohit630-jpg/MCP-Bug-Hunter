/**
 * Logger utility - outputs to stderr only (never stdout for MCP stdio transport)
 */

import pino from "pino";

const isDevelopment = process.env.NODE_ENV !== "production";

// Create logger that writes to stderr
export const logger = pino({
  level: isDevelopment ? "debug" : "info",
  transport: isDevelopment ? {
    target: "pino-pretty",
    options: {
      colorize: true,
      translateTime: "HH:MM:ss Z",
      ignore: "pid,hostname",
    },
  } : undefined,
}, process.stderr);

/**
 * Create a child logger with a component name
 */
export function createLogger(component: string) {
  return logger.child({ component });
}

/**
 * Log an error safely - converts Error to serializable form for pino
 */
export function logError(msg: string, error: unknown) {
  const err = error instanceof Error
    ? { message: error.message, stack: error.stack, name: error.name }
    : String(error);
  logger.error({ err }, msg);
}