import { tool } from "@opencode-ai/plugin"
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "fs"
import { join } from "path"
import { createHash } from "crypto"
import { logCustodyEntry } from "../lib/exec"
import { ResilientHttpClient } from "@forcecode/security"

const VT_API_BASE = "https://www.virustotal.com/api/v3"
const CACHE_FILE = "vt-cache.json"

interface VTCache {
  [hash: string]: {
    result: unknown
    timestamp: number
  }
}

function loadCache(caseDir: string): VTCache {
  const cachePath = join(caseDir, CACHE_FILE)
  if (!existsSync(cachePath)) return {}
  try {
    return JSON.parse(readFileSync(cachePath, "utf-8"))
  } catch {
    return {}
  }
}

function saveCache(caseDir: string, cache: VTCache): void {
  const cachePath = join(caseDir, CACHE_FILE)
  if (!existsSync(caseDir)) {
    mkdirSync(caseDir, { recursive: true })
  }
  writeFileSync(cachePath, JSON.stringify(cache, null, 2))
}

function getApiKey(): string | undefined {
  return process.env.VT_API_KEY || process.env.VIRUSTOTAL_API_KEY
}

function hashData(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex")
}

export const VtHashLookup = tool({
  description:
    "Look up a file hash (SHA-256, SHA-1, or MD5) on VirusTotal to check if it has been " +
    "seen before. Hash-only lookup — does NOT upload files. Results are cached per-case to " +
    "avoid burning API quota. Requires VT_API_KEY or VIRUSTOTAL_API_KEY environment variable.",
  args: {
    hash: tool.schema
      .string()
      .describe("File hash to look up (SHA-256, SHA-1, or MD5)"),
    caseDir: tool.schema
      .string()
      .optional()
      .describe("Case directory for result caching (default: current directory)"),
    useCache: tool.schema
      .boolean()
      .optional()
      .describe("Use cached results if available (default: true)"),
  },
  async execute(args, ctx) {
    const apiKey = getApiKey()
    if (!apiKey) {
      return {
        output: "Error: No VirusTotal API key configured. " +
          "Set VT_API_KEY or VIRUSTOTAL_API_KEY environment variable.",
        title: "VirusTotal Error",
      }
    }

    const normalizedHash = args.hash.toLowerCase().trim()
    if (!/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(normalizedHash)) {
      return {
        output: `Error: Invalid hash format '${normalizedHash}'. Expected MD5 (32), SHA-1 (40), or SHA-256 (64) hex chars.`,
        title: "VirusTotal Error",
      }
    }

    const caseDir = args.caseDir || ctx.directory
    const useCache = args.useCache !== false

    if (useCache) {
      const cache = loadCache(caseDir)
      if (cache[normalizedHash]) {
        const age = Date.now() - cache[normalizedHash].timestamp
        const maxAge = 7 * 24 * 60 * 60 * 1000
        if (age < maxAge) {
          logCustodyEntry(caseDir, {
            tool: "vt_hash_lookup",
            args: { hash: normalizedHash, cached: true },
            inputHash: normalizedHash,
          })
          return {
            title: `VT lookup (cached): ${normalizedHash.substring(0, 16)}...`,
            output: JSON.stringify(cache[normalizedHash].result, null, 2),
            metadata: { cached: true, age },
          }
        }
      }
    }

    try {
      // All external HTTP flows through ResilientHttpClient: finite timeout,
      // bounded exponential backoff, Retry-After respected on 429/5xx.
      const client = new ResilientHttpClient({
        provider: "virustotal",
        headers: { "x-apikey": apiKey, Accept: "application/json" },
        timeoutMs: 15_000,
        maxRetries: 3,
      })
      const response = await client.request("GET", `${VT_API_BASE}/files/${normalizedHash}`)

      if (response.status === 404) {
        const result = {
          hash: normalizedHash,
          found: false,
          message: "Hash not found in VirusTotal database",
        }

        if (useCache) {
          const cache = loadCache(caseDir)
          cache[normalizedHash] = { result, timestamp: Date.now() }
          saveCache(caseDir, cache)
        }

        logCustodyEntry(caseDir, {
          tool: "vt_hash_lookup",
          args: { hash: normalizedHash, cached: false },
          inputHash: normalizedHash,
          outputHash: "not-found",
        })

        return {
          title: `VT lookup: not found`,
          output: JSON.stringify(result, null, 2),
          metadata: { found: false },
        }
      }

      if (!response.ok) {
        // Structured, non-retryable surface of the provider failure. The body
        // preview comes from ResilientHttpClient's sanitized error details.
        return {
          output: `Error: VirusTotal request failed permanently (HTTP ${response.status}). ` +
            `Check API key validity and quota; the resilient client already applied timeout/retry policy.`,
          title: "VirusTotal Error",
        }
      }

      const data = JSON.parse(response.text) as any
      const attrs = data?.data?.attributes || {}
      const stats = attrs.last_analysis_stats || {}

      const result = {
        hash: normalizedHash,
        found: true,
        malicious: stats.malicious || 0,
        suspicious: stats.suspicious || 0,
        undetected: stats.undetected || 0,
        type: attrs.type_description || "unknown",
        names: (attrs.names || []).slice(0, 5),
        firstSeen: attrs.first_submission_date
          ? new Date(attrs.first_submission_date * 1000).toISOString()
          : "unknown",
        lastAnalysis: attrs.last_analysis_date
          ? new Date(attrs.last_analysis_date * 1000).toISOString()
          : "unknown",
      }

      if (useCache) {
        const cache = loadCache(caseDir)
        cache[normalizedHash] = { result, timestamp: Date.now() }
        saveCache(caseDir, cache)
      }

      logCustodyEntry(caseDir, {
        tool: "vt_hash_lookup",
        args: { hash: normalizedHash, cached: false },
        inputHash: normalizedHash,
        outputHash: hashData(JSON.stringify(result)),
      })

      return {
        title: `VT lookup: ${result.malicious} detections`,
        output: JSON.stringify(result, null, 2),
        metadata: {
          found: true,
          malicious: result.malicious,
          suspicious: result.suspicious,
        },
      }
    } catch (error: any) {
      return {
        output: `Error: VirusTotal API request failed: ${error.message}`,
        title: "VirusTotal Error",
      }
    }
  },
})
