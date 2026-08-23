import { tool } from "@opencode-ai/plugin"
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "fs"
import { join } from "path"

const ABUSEIPDB_CACHE_FILE = "abuseipdb-cache.json"

interface AbuseIPDBCache {
  [ip: string]: {
    result: unknown
    timestamp: number
  }
}

function loadCache(caseDir: string): AbuseIPDBCache {
  const cachePath = join(caseDir, ABUSEIPDB_CACHE_FILE)
  if (!existsSync(cachePath)) return {}
  try {
    return JSON.parse(readFileSync(cachePath, "utf-8"))
  } catch {
    return {}
  }
}

function saveCache(caseDir: string, cache: AbuseIPDBCache): void {
  const cachePath = join(caseDir, ABUSEIPDB_CACHE_FILE)
  if (!existsSync(caseDir)) {
    mkdirSync(caseDir, { recursive: true })
  }
  writeFileSync(cachePath, JSON.stringify(cache, null, 2))
}

function getApiKey(): string | undefined {
  return process.env.ABUSEIPDB_API_KEY
}

export const AbuseIPDBLookup = tool({
  description:
    "Look up IP reputation on AbuseIPDB. Read-only lookup — checks IP confidence score, " +
    "reports, and abuse categories. Requires ABUSEIPDB_API_KEY environment variable.",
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
        output: "Error: No AbuseIPDB API key configured. Set ABUSEIPDB_API_KEY environment variable.",
        title: "AbuseIPDB Error",
      }
    }

    const ip = args.ip.trim()
    if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
      return {
        output: `Error: Invalid IP address format: ${ip}`,
        title: "AbuseIPDB Error",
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
            title: `AbuseIPDB lookup (cached): ${ip}`,
            output: JSON.stringify(cache[ip].result, null, 2),
            metadata: { cached: true, age },
          }
        }
      }
    }

    try {
      const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`
      const response = await fetch(url, {
        headers: {
          "Key": apiKey,
          "Accept": "application/json",
        },
      })

      if (!response.ok) {
        const body = await response.text()
        return {
          output: `Error: AbuseIPDB API returned ${response.status}: ${body}`,
          title: "AbuseIPDB Error",
        }
      }

      const data = await response.json() as any
      const info = data?.data || {}

      const result = {
        ip,
        found: true,
        abuseConfidenceScore: info.abuseConfidenceScore || 0,
        countryCode: info.countryCode || "unknown",
        isp: info.isp || "unknown",
        domain: info.domain || "unknown",
        usageType: info.usageType || "unknown",
        reports: info.totalReports || 0,
        lastReportedAt: info.lastReportedAt || "never",
        isWhitelisted: info.isWhitelisted || false,
      }

      if (useCache) {
        const cache = loadCache(caseDir)
        cache[ip] = { result, timestamp: Date.now() }
        saveCache(caseDir, cache)
      }

      const riskLevel = result.abuseConfidenceScore >= 50 ? "HIGH" :
        result.abuseConfidenceScore >= 20 ? "MEDIUM" : "LOW"

      return {
        title: `AbuseIPDB: ${ip} [${riskLevel} risk]`,
        output: JSON.stringify(result, null, 2),
        metadata: {
          abuseConfidenceScore: result.abuseConfidenceScore,
          riskLevel,
          reports: result.reports,
        },
      }
    } catch (error: any) {
      return {
        output: `Error: AbuseIPDB API request failed: ${error.message}`,
        title: "AbuseIPDB Error",
      }
    }
  },
})
