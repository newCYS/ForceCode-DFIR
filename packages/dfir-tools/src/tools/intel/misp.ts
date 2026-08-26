import { tool } from "@opencode-ai/plugin"
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "fs"
import { join } from "path"
import { ResilientHttpClient } from "@forcecode/security"

const MISP_CACHE_FILE = "misp-cache.json"

interface MISPCache {
  [indicator: string]: {
    result: unknown
    timestamp: number
  }
}

function loadCache(caseDir: string): MISPCache {
  const cachePath = join(caseDir, MISP_CACHE_FILE)
  if (!existsSync(cachePath)) return {}
  try {
    return JSON.parse(readFileSync(cachePath, "utf-8"))
  } catch {
    return {}
  }
}

function saveCache(caseDir: string, cache: MISPCache): void {
  const cachePath = join(caseDir, MISP_CACHE_FILE)
  if (!existsSync(caseDir)) {
    mkdirSync(caseDir, { recursive: true })
  }
  writeFileSync(cachePath, JSON.stringify(cache, null, 2))
}

function getApiKey(): string | undefined {
  return process.env.MISP_API_KEY
}

function getMispUrl(): string | undefined {
  return process.env.MISP_URL
}

export const MispLookup = tool({
  description:
    "Query a MISP instance for existing events/attributes matching an IOC (IP, domain, hash, URL). " +
    "Read-only lookup — does NOT submit new events. Requires MISP_URL and MISP_API_KEY environment variables.",
  args: {
    indicator: tool.schema
      .string()
      .describe("IOC to look up (IP, domain, hash, URL)"),
    indicatorType: tool.schema
      .string()
      .optional()
      .describe("IOC type hint: ip, domain, hash, url (auto-detected if omitted)"),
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
    const mispUrl = getMispUrl()

    if (!apiKey || !mispUrl) {
      return {
        output: "Error: MISP not configured. Set MISP_URL and MISP_API_KEY environment variables.",
        title: "MISP Error",
      }
    }

    const caseDir = args.caseDir || ctx.directory
    const useCache = args.useCache !== false
    const indicator = args.indicator.trim()

    if (useCache) {
      const cache = loadCache(caseDir)
      if (cache[indicator]) {
        const age = Date.now() - cache[indicator].timestamp
        const maxAge = 7 * 24 * 60 * 60 * 1000
        if (age < maxAge) {
          return {
            title: `MISP lookup (cached): ${indicator}`,
            output: JSON.stringify(cache[indicator].result, null, 2),
            metadata: { cached: true, age },
          }
        }
      }
    }

    const type = args.indicatorType || detectIndicatorType(indicator)

    try {
      const client = new ResilientHttpClient({
        provider: "misp",
        headers: {
          "Authorization": apiKey,
          "Accept": "application/json",
          "Content-Type": "application/json",
        },
        timeoutMs: 20_000,
        maxRetries: 3,
      })
      const response = await client.request("POST", `${mispUrl}/attributes/restSearch`, {
        body: JSON.stringify({
          value: indicator,
          type: type !== "auto" ? type : undefined,
          limit: 10,
        }),
      })

      if (!response.ok) {
        return {
          output: `Error: MISP request failed permanently (HTTP ${response.status}). ` +
            `Check MISP_URL/MISP_API_KEY configuration; timeout/retry policy already applied.`,
          title: "MISP Error",
        }
      }

      const data = JSON.parse(response.text) as any
      const attributes = data?.response || []

      const result = {
        indicator,
        found: attributes.length > 0,
        count: attributes.length,
        events: attributes.map((attr: any) => ({
          eventId: attr.Attribute?.event_id,
          type: attr.Attribute?.type,
          value: attr.Attribute?.value,
          comment: attr.Attribute?.comment,
          timestamp: attr.Attribute?.timestamp,
          toIds: attr.Attribute?.to_ids,
        })),
      }

      if (useCache) {
        const cache = loadCache(caseDir)
        cache[indicator] = { result, timestamp: Date.now() }
        saveCache(caseDir, cache)
      }

      return {
        title: `MISP: ${result.count} attributes found`,
        output: JSON.stringify(result, null, 2),
        metadata: {
          found: result.found,
          count: result.count,
        },
      }
    } catch (error: any) {
      return {
        output: `Error: MISP API request failed: ${error.message}`,
        title: "MISP Error",
      }
    }
  },
})

function detectIndicatorType(indicator: string): string {
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(indicator)) return "ip-src"
  if (/^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(indicator)) return "sha256"
  if (/^https?:\/\//.test(indicator)) return "url"
  if (indicator.includes(".")) return "domain"
  return "auto"
}
