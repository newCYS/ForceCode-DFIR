import { tool } from "@opencode-ai/plugin"
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "fs"
import { join } from "path"
import { ResilientHttpClient } from "@forcecode/security"

const SHODAN_CACHE_FILE = "shodan-cache.json"

interface ShodanCache {
  [ip: string]: {
    result: unknown
    timestamp: number
  }
}

function loadCache(caseDir: string): ShodanCache {
  const cachePath = join(caseDir, SHODAN_CACHE_FILE)
  if (!existsSync(cachePath)) return {}
  try {
    return JSON.parse(readFileSync(cachePath, "utf-8"))
  } catch {
    return {}
  }
}

function saveCache(caseDir: string, cache: ShodanCache): void {
  const cachePath = join(caseDir, SHODAN_CACHE_FILE)
  if (!existsSync(caseDir)) {
    mkdirSync(caseDir, { recursive: true })
  }
  writeFileSync(cachePath, JSON.stringify(cache, null, 2))
}

function getApiKey(): string | undefined {
  return process.env.SHODAN_API_KEY
}

export const ShodanLookup = tool({
  description:
    "Look up host/service information for an IP on Shodan. Read-only — shows open ports, " +
    "services, banners, and vulnerabilities. Requires SHODAN_API_KEY environment variable.",
  args: {
    ip: tool.schema
      .string()
      .describe("IP address to look up"),
    caseDir: tool.schema
      .string()
      .optional()
      .describe("Case directory for result caching"),
    useCache: tool.schema
      .boolean()
      .optional()
      .describe("Use cached results if available (default: true)"),
  },
  async execute(args, ctx) {
    const apiKey = getApiKey()
    if (!apiKey) {
      return {
        output: "Error: No Shodan API key configured. Set SHODAN_API_KEY environment variable.",
        title: "Shodan Error",
      }
    }

    const ip = args.ip.trim()
    if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
      return {
        output: `Error: Invalid IP address format: ${ip}`,
        title: "Shodan Error",
      }
    }

    const caseDir = args.caseDir || ctx.directory
    const useCache = args.useCache !== false

    if (useCache) {
      const cache = loadCache(caseDir)
      if (cache[ip]) {
        const age = Date.now() - cache[ip].timestamp
        const maxAge = 24 * 60 * 60 * 1000
        if (age < maxAge) {
          return {
            title: `Shodan lookup (cached): ${ip}`,
            output: JSON.stringify(cache[ip].result, null, 2),
            metadata: { cached: true, age },
          }
        }
      }
    }

    try {
      // NOTE: Shodan's REST API requires the key as a query parameter. The
      // resilient client strips query strings from anything it surfaces in
      // errors/logs, so the key never leaks through this layer.
      const client = new ResilientHttpClient({ provider: "shodan", timeoutMs: 15_000, maxRetries: 3 })
      const response = await client.request(
        "GET",
        `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(apiKey)}`,
      )

      if (response.status === 404) {
        const result = {
          ip,
          found: false,
          message: "No information available for this IP",
        }

        if (useCache) {
          const cache = loadCache(caseDir)
          cache[ip] = { result, timestamp: Date.now() }
          saveCache(caseDir, cache)
        }

        return {
          title: `Shodan: ${ip} (not found)`,
          output: JSON.stringify(result, null, 2),
          metadata: { found: false },
        }
      }

      if (!response.ok) {
        return {
          output: `Error: Shodan request failed permanently (HTTP ${response.status}). ` +
            `Check SHODAN_API_KEY validity and quota; timeout/retry policy already applied.`,
          title: "Shodan Error",
        }
      }

      const data = JSON.parse(response.text) as any

      const result = {
        ip,
        found: true,
        org: data.org || "unknown",
        os: data.os || "unknown",
        isp: data.isp || "unknown",
        ports: data.ports || [],
        services: (data.data || []).map((svc: any) => ({
          port: svc.port,
          protocol: svc.transport,
          product: svc.product || "unknown",
          version: svc.version || "unknown",
          banner: (svc.data || "").substring(0, 200),
        })),
        vulnerabilities: data.vulns || [],
        hostnames: data.hostnames || [],
      }

      if (useCache) {
        const cache = loadCache(caseDir)
        cache[ip] = { result, timestamp: Date.now() }
        saveCache(caseDir, cache)
      }

      return {
        title: `Shodan: ${ip} — ${result.ports.length} open ports`,
        output: JSON.stringify(result, null, 2),
        metadata: {
          found: true,
          ports: result.ports,
          vulnerabilities: result.vulnerabilities.length,
        },
      }
    } catch (error: any) {
      return {
        output: `Error: Shodan API request failed: ${error.message}`,
        title: "Shodan Error",
      }
    }
  },
})
