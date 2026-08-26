/**
 * ForceCode DFIR — ResourceLimiter.
 *
 * Hard resource limits applied BEFORE expensive processing. All limits are
 * configurable via environment variables (documented in docs/SANDBOX-MODEL.md)
 * and every rejection produces a structured, retryable=false error.
 */

import { statSync } from "fs"
import { FileTooLargeError, ResourceLimitError, formatBytes } from "./errors"

export interface LimitConfig {
  maxFileBytes: number
  maxArchiveBytes: number
  maxExtractedBytes: number
  maxArchiveFiles: number
  maxArchiveDepth: number
  maxOutputBytes: number
  maxExecutionMs: number
}

export const DEFAULT_LIMITS: LimitConfig = {
  maxFileBytes: 512 * 1024 * 1024, // 512 MB single evidence file
  maxArchiveBytes: 256 * 1024 * 1024, // 256 MB archive input
  maxExtractedBytes: 2 * 1024 * 1024 * 1024, // 2 GB total extraction (decompression bomb guard)
  maxArchiveFiles: 50_000,
  maxArchiveDepth: 5,
  maxOutputBytes: 64 * 1024 * 1024, // 64 MB captured tool output
  maxExecutionMs: 10 * 60 * 1000, // 10 minutes per tool invocation
}

function numEnv(env: Record<string, string | undefined>, key: string, fallback: number): number {
  const raw = env[key]
  if (!raw) return fallback
  const parsed = Number(raw)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback
}

export class ResourceLimiter {
  readonly limits: LimitConfig

  constructor(envOrLimits: Record<string, string | undefined> | Partial<LimitConfig> = process.env) {
    const isEnv = (v: unknown): v is Record<string, string | undefined> =>
      typeof v === "object" && v !== null && Object.values(v).every((x) => x === undefined || typeof x === "string")
    if (isEnv(envOrLimits)) {
      this.limits = {
        maxFileBytes: numEnv(envOrLimits, "FORCECODE_MAX_FILE_SIZE", DEFAULT_LIMITS.maxFileBytes),
        maxArchiveBytes: numEnv(envOrLimits, "FORCECODE_MAX_ARCHIVE_SIZE", DEFAULT_LIMITS.maxArchiveBytes),
        maxExtractedBytes: numEnv(envOrLimits, "FORCECODE_MAX_EXTRACTED_SIZE", DEFAULT_LIMITS.maxExtractedBytes),
        maxArchiveFiles: numEnv(envOrLimits, "FORCECODE_MAX_ARCHIVE_FILES", DEFAULT_LIMITS.maxArchiveFiles),
        maxArchiveDepth: numEnv(envOrLimits, "FORCECODE_MAX_ARCHIVE_DEPTH", DEFAULT_LIMITS.maxArchiveDepth),
        maxOutputBytes: numEnv(envOrLimits, "FORCECODE_MAX_OUTPUT_SIZE", DEFAULT_LIMITS.maxOutputBytes),
        maxExecutionMs: numEnv(envOrLimits, "FORCECODE_MAX_EXECUTION_TIME", DEFAULT_LIMITS.maxExecutionMs),
      }
    } else {
      this.limits = { ...DEFAULT_LIMITS, ...envOrLimits }
    }
  }

  /** Stat + size check before reading/parsing an evidence file. */
  assertFileSize(path: string, kind: "file" | "archive" = "file"): { bytes: number } {
    let size = 0
    try {
      size = statSync(path).size
    } catch {
      // Non-existent/unreadable paths are surfaced by the caller's own open().
      return { bytes: 0 }
    }
    const limit = kind === "archive" ? this.limits.maxArchiveBytes : this.limits.maxFileBytes
    if (size > limit) throw new FileTooLargeError(path, size, limit, kind)
    return { bytes: size }
  }

  /**
   * Running tally for archive/extraction routines. Feed each extracted entry;
   * throws the moment the cumulative budget is exceeded (decompression bomb).
   */
  extractor(): ExtractionGuard {
    return new ExtractionGuard(this)
  }

  assertExecutionTime(elapsedMs: number): void {
    if (elapsedMs > this.limits.maxExecutionMs) {
      throw new ResourceLimitError("EXECUTION_TIMEOUT", `operation exceeded ${formatBytes(this.limits.maxExecutionMs)}ms budget`, {
        elapsed_ms: elapsedMs,
        limit_ms: this.limits.maxExecutionMs,
      })
    }
  }

  truncateOutput(output: string): { text: string; truncated: boolean; limit: string } {
    const buf = Buffer.from(output, "utf-8")
    if (buf.length <= this.limits.maxOutputBytes) return { text: output, truncated: false, limit: formatBytes(this.limits.maxOutputBytes) }
    return { text: buf.subarray(0, this.limits.maxOutputBytes).toString("utf-8"), truncated: true, limit: formatBytes(this.limits.maxOutputBytes) }
  }
}

export class ExtractionGuard {
  private totalBytes = 0
  private fileCount = 0
  constructor(private readonly limiter: ResourceLimiter) {}

  /** Record one extracted entry. `depth` is nesting depth of the entry inside archives. */
  entry(bytes: number, path: string, depth = 1): void {
    this.fileCount++
    this.totalBytes += bytes
    if (depth > this.limiter.limits.maxArchiveDepth) {
      throw new ResourceLimitError("ARCHIVE_NESTING_TOO_DEEP", `archive nesting exceeds depth ${this.limiter.limits.maxArchiveDepth} at ${path}`, {
        depth,
        limit: this.limiter.limits.maxArchiveDepth,
      })
    }
    if (this.totalBytes > this.limiter.limits.maxExtractedBytes) {
      throw new ResourceLimitError("EXTRACTED_SIZE_EXCEEDED", `total extracted size exceeds ${formatBytes(this.limiter.limits.maxExtractedBytes)} (decompression bomb protection)`, {
        actual_size: formatBytes(this.totalBytes),
        limit: formatBytes(this.limiter.limits.maxExtractedBytes),
      })
    }
    if (this.fileCount > this.limiter.limits.maxArchiveFiles) {
      throw new ResourceLimitError("ARCHIVE_FILE_COUNT_EXCEEDED", `archive contains more than ${this.limiter.limits.maxArchiveFiles} entries`, {
        count: this.fileCount,
        limit: this.limiter.limits.maxArchiveFiles,
      })
    }
  }

  get stats(): { totalBytes: number; fileCount: number } {
    return { totalBytes: this.totalBytes, fileCount: this.fileCount }
  }
}

/** Shared default limiter. */
export const resourceLimiter = new ResourceLimiter()
