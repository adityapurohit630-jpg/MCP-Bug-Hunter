/**
 * Report persistence to disk.
 * Saves reports as JSON, Markdown, and screenshots.
 * Directory: reports/{hackathon}/{reportId}/
 */

import { writeFileSync, mkdirSync } from "fs";
import { join } from "path";
import type { Report } from "../core/types.js";
import { generateJsonReport } from "./json.js";
import { generateMarkdownReport } from "./markdown.js";
import { createLogger, logError } from "../utils/logger.js";

const logger = createLogger("persistence");

/**
 * Save a report to disk as JSON, Markdown, and screenshots.
 * Directory: reports/{hackathon}/{reportId}/
 */
export function saveReportToDisk(report: Report): void {
  try {
    const reportDir = join("reports", report.hackathon, report.id);
    mkdirSync(reportDir, { recursive: true });

    // Save JSON report
    const jsonReport = generateJsonReport(report, { pretty: true });
    writeFileSync(join(reportDir, "report.json"), jsonReport, "utf-8");

    // Save Markdown report
    const mdReport = generateMarkdownReport(report);
    writeFileSync(join(reportDir, "report.md"), mdReport, "utf-8");

    // Save screenshots
    for (const scan of report.scans) {
      if (scan.evidence.screenshot) {
        writeFileSync(join(reportDir, `${scan.scanId}.png`), scan.evidence.screenshot);
      }
    }

    logger.info(`Report saved to disk: ${reportDir}`);
  } catch (error) {
    logError("Failed to save report to disk", error);
  }
}