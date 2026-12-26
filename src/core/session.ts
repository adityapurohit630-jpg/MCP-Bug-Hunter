/**
 * Browser session management using Playwright
 * Handles both attach (CDP) and launch modes with proper cleanup
 */

import { chromium, Browser, BrowserContext, Page, CDPSession, Route } from "playwright";
import type { BrowserConfig, ScopeConfig, CrawlerConfig } from "../config/schema.js";
import { v4 as uuidv4 } from "uuid";
import { createLogger, logError } from "../utils/logger.js";

const logger = createLogger("session");

export interface SessionOptions {
  config: BrowserConfig;
  scope: ScopeConfig;
  crawler: CrawlerConfig;
  mode?: "launch" | "attach";
  attachPort?: number;
}

export interface Session {
  id: string;
  browser: Browser;
  context: BrowserContext;
  page: Page;
  cdpSession: CDPSession;
  mode: "launch" | "attach";
  ownsContext: boolean;
  ownsPage: boolean;
  scopeRouteHandler: (route: Route) => Promise<void>;
  createdAt: number;
  pageCount: number;
}

/**
 * Create a new browser session
 */
export async function createSession(options: SessionOptions): Promise<Session> {
  const { config, scope, crawler, mode = config.default_mode, attachPort = config.attach_port } = options;
  
  let browser: Browser;
  let context: BrowserContext;
  let page: Page;
  let cdpSession: CDPSession;
  let ownsContext = mode === "launch";
  let ownsPage = mode === "launch";
  
  if (mode === "attach") {
    logger.info(`Attaching to Chrome on port ${attachPort}`);
    browser = await chromium.connectOverCDP({
      endpointURL: `http://localhost:${attachPort}`,
    });
    
    // Get existing context or create new one
    const contexts = browser.contexts();
    context = contexts[0] || await browser.newContext();
    ownsContext = contexts.length === 0;
    
    // Get existing page or create new one
    const pages = context.pages();
    page = pages[0] || await context.newPage();
    ownsPage = pages.length === 0;
    
    // Create CDP session for low-level access
    cdpSession = await context.newCDPSession(page);
    
    logger.info("Attached to existing Chrome session");
  } else {
    logger.info("Launching new Chrome instance with temp profile");
    
    // Launch with isolated profile
    browser = await chromium.launch({
      headless: config.headless,
      args: [
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-background-timer-throttling",
        "--disable-backgrounding-occluded-windows",
        "--disable-breakpad",
        "--disable-client-side-phishing-detection",
        "--disable-component-extensions-with-background-pages",
        "--disable-default-apps",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-features=TranslateUI,BlinkGenPropertyTrees",
        "--disable-hang-monitor",
        "--disable-ipc-flooding-protection",
        "--disable-popup-blocking",
        "--disable-prompt-on-repost",
        "--disable-renderer-backgrounding",
        "--disable-sync",
        "--force-color-profile=srgb",
        "--metrics-recording-only",
        "--no-report-upload",
        "--use-mock-keychain",
        "--enable-automation",
        "--password-store=basic",
      ],
      // Use isolated user data dir if specified
      ...(config.user_data_dir ? { userDataDir: config.user_data_dir } : {}),
    });
    
    context = await browser.newContext({
      viewport: config.viewport,
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      ignoreHTTPSErrors: true,
      // Record video if needed
      // recordVideo: { dir: "./videos" },
    });
    
    page = await context.newPage();
    cdpSession = await context.newCDPSession(page);
    
    logger.info("Launched new Chrome instance");
  }
  
  // Set up request interception for required headers
  const scopeRouteHandler = await setupRequestInterception(context, scope);
  
  // Set viewport
  await page.setViewportSize(config.viewport);
  
  const session: Session = {
    id: uuidv4(),
    browser,
    context,
    page,
    cdpSession,
    mode,
    ownsContext,
    ownsPage,
    scopeRouteHandler,
    createdAt: Date.now(),
    pageCount: 0,
  };
  
  // Track page navigations
  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame()) {
      session.pageCount++;
      logger.debug(`Navigation #${session.pageCount}: ${frame.url()}`);
    }
  });
  
  return session;
}

/**
 * Set up request interception to inject required headers and enforce scope.
 * Blocks ALL requests (navigation, XHR, fetch, resources) to out-of-scope URLs.
 */
async function setupRequestInterception(context: BrowserContext, scope: ScopeConfig): Promise<(route: Route) => Promise<void>> {
  const routeHandler = async (route: Route) => {
    const request = route.request();
    const url = request.url();

    // Hard scope enforcement: block ANY request to out-of-scope URL
    if (!isUrlInScope(url, scope)) {
      logger.warn({ url, resourceType: request.resourceType() }, "Blocking out-of-scope request");
      await route.abort("blockedbyclient");
      return;
    }

    // Inject required headers for in-scope requests
    if (Object.keys(scope.required_headers).length > 0) {
      const headers = { ...request.headers(), ...scope.required_headers as Record<string, string> };
      await route.continue({ headers });
      return;
    }

    await route.continue();
  };
  await context.route("**/*", routeHandler);
  return routeHandler;
}

/**
 * Navigate to URL with scope enforcement and robots.txt check
 */
export async function navigateWithScope(
  session: Session,
  url: string,
  scope: ScopeConfig,
  crawler?: CrawlerConfig,
  options: { waitUntil?: "load" | "domcontentloaded" | "networkidle"; timeoutMs?: number } = {}
): Promise<{ success: boolean; error?: string; responseCode?: number }> {
  const { page } = session;
  
  // Enforce scope
  if (!isUrlInScope(url, scope)) {
    logger.warn({ url }, "Blocking out-of-scope navigation");
    return { success: false, error: `URL not in allowed scope: ${url}` };
  }
  
  // Enforce robots.txt when enabled
  if (crawler?.respect_robots_txt) {
    const robotsAllowed = await isAllowedByRobots(url);
    if (!robotsAllowed) {
      logger.warn({ url }, "Blocking URL disallowed by robots.txt");
      return { success: false, error: `URL disallowed by robots.txt: ${url}` };
    }
  }
  
  try {
    const response = await page.goto(url, {
      waitUntil: options.waitUntil || "domcontentloaded",
      timeout: options.timeoutMs || 30000,
    });
    
    return {
      success: true,
      responseCode: response?.status() || 0,
    };
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Check if URL is allowed by robots.txt
 * Caches results per origin with a 1-hour TTL
 */
const robotsCache = new Map<string, { allowed: boolean; expires: number }>();

async function isAllowedByRobots(url: string): Promise<boolean> {
  try {
    const parsed = new URL(url);
    const robotsUrl = `${parsed.origin}/robots.txt`;
    const now = Date.now();

    // Check cache (1 hour TTL)
    const cached = robotsCache.get(robotsUrl);
    if (cached && cached.expires > now) {
      return cached.allowed;
    }

    // Fetch robots.txt
    const resp = await fetch(robotsUrl);
    if (!resp.ok) {
      // No robots.txt = allowed
      robotsCache.set(robotsUrl, { allowed: true, expires: now + 3600000 });
      return true;
    }

    const content = await resp.text();
    const allowed = evaluateRobotsRules(content, url);
    robotsCache.set(robotsUrl, { allowed, expires: now + 3600000 });
    return allowed;
  } catch {
    // On error, fail open (allow)
    return true;
  }
}

/**
 * Evaluate robots.txt rules against a URL
 * Exported for testing
 */
export function evaluateRobotsRules(content: string, url: string): boolean {
  const lines = content.split("\n");
  let currentUA = "*";
  let disallowed = false;
  let allowed = true;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const lower = trimmed.toLowerCase();
    if (lower.startsWith("user-agent:")) {
      const ua = trimmed.split(":")[1]?.trim().toLowerCase() || "*";
      currentUA = ua;
    } else if ((currentUA === "*" || currentUA === "bug-hunter") && lower.startsWith("disallow:")) {
      const path = trimmed.split(":")[1]?.trim();
      if (path) {
        try {
          const parsedUrl = new URL(url);
          if (parsedUrl.pathname.startsWith(path)) {
            disallowed = true;
          }
        } catch {
          // ignore parse errors
        }
      }
    } else if ((currentUA === "*" || currentUA === "bug-hunter") && lower.startsWith("allow:")) {
      const path = trimmed.split(":")[1]?.trim();
      if (path) {
        try {
          const parsedUrl = new URL(url);
          if (parsedUrl.pathname.startsWith(path)) {
            allowed = true;
            disallowed = false;
          }
        } catch {
          // ignore parse errors
        }
      }
    }
  }

  return !disallowed && allowed;
}

/**
 * Check if URL is within allowed scope
 */
export function isUrlInScope(url: string, scope: ScopeConfig): boolean {
  try {
    const parsed = new URL(url);

    if (!isUrlOnAllowedDomain(url, scope)) return false;

    // Check excluded paths
    const pathname = parsed.pathname;
    for (const excluded of scope.excluded_paths) {
      const pattern = excluded.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
      const regex = new RegExp(`^${pattern}$`);
      if (regex.test(pathname)) return false;
    }
    
    return true;
  } catch {
    return false;
  }
}

function isUrlOnAllowedDomain(url: string, scope: ScopeConfig): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    if (scope.allowed_domains.length === 0) return true;

    const hostname = parsed.hostname.toLowerCase();
    return scope.allowed_domains.some((configuredDomain) => {
      const domain = configuredDomain.toLowerCase();
      if (domain.startsWith("*.")) {
        const suffix = domain.slice(2);
        return hostname === suffix || hostname.endsWith(`.${suffix}`);
      }
      return hostname === domain;
    });
  } catch {
    return false;
  }
}

export function resolveCrawlerOptions(
  config: CrawlerConfig,
  requested: { maxPages?: number; maxDepth?: number; delayMs?: number } = {}
): { maxPages: number; maxDepth: number; delayMs: number } {
  const finiteInteger = (value: number | undefined, fallback: number): number =>
    value !== undefined && Number.isFinite(value) ? Math.floor(value) : fallback;

  const requestedPages = Math.max(1, finiteInteger(requested.maxPages, config.max_pages));
  const requestedDepth = Math.max(0, finiteInteger(requested.maxDepth, config.max_depth));
  const requestedDelay = Math.max(0, finiteInteger(requested.delayMs, config.delay_ms));

  return {
    maxPages: Math.min(config.max_pages, requestedPages),
    maxDepth: Math.min(config.max_depth, requestedDepth),
    delayMs: Math.max(config.delay_ms, requestedDelay),
  };
}

/**
 * Close session and clean up
 */
export async function closeSession(session: Session): Promise<void> {
  logger.info(`Closing session ${session.id} (mode: ${session.mode}, pages: ${session.pageCount})`);
  
  try {
    if (session.mode === "launch") {
      await session.context.close();
      await session.browser.close();
    } else {
      await session.context.unroute("**/*", session.scopeRouteHandler);
      if (session.ownsContext) {
        await session.context.close();
      } else if (session.ownsPage && !session.page.isClosed()) {
        await session.page.close();
      }
      await session.browser.close();
    }
  } catch (error) {
    logError("Error closing session", error);
  }
}

/**
 * Create a new page in existing context (for multi-page scans)
 */
export async function createPage(session: Session): Promise<Page> {
  const page = await session.context.newPage();
  await page.setViewportSize(session.page.viewportSize() || { width: 1280, height: 720 });
  
  // Apply same request interception
  // Note: route handlers are per-context, so new pages inherit them
  
  return page;
}