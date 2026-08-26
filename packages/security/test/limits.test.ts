import { describe, expect, it } from "bun:test"
import { DEFAULT_LIMITS, ResourceLimiter } from "../src/limits"
import { FileTooLargeError, ResourceLimitError } from "../src/errors"
import { mkdtempSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

describe("ResourceLimiter — file size gates (negative-first)", () => {
  it("rejects oversized files BEFORE processing", () => {
    const dir = mkdtempSync(join(tmpdir(), "fc-limits-"))
    try {
      const bigFile = join(dir, "big.bin")
      writeFileSync(bigFile, Buffer.alloc(1000))

      const limiter = new ResourceLimiter({ maxFileBytes: 500 })
      expect(() => limiter.assertFileSize(bigFile)).toThrow(FileTooLargeError)

      try {
        limiter.assertFileSize(bigFile)
        expect.unreachable()
      } catch (e) {
        const err = e as FileTooLargeError
        const json = err.toJSON()
        expect(json.code).toBe("FILE_TOO_LARGE")
        expect(json.details).toMatchObject({ limit: "500 B" })
        expect(String(json.details!.actual_size)).toMatch(/\d+(\.\d+)? (B|KB)/)
      }

      // Within limit passes and reports size.
      const small = join(dir, "small.bin")
      writeFileSync(small, Buffer.alloc(100))
      expect(limiter.assertFileSize(small)).toEqual({ bytes: 100 })
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("applies a stricter archive budget", () => {
    const dir = mkdtempSync(join(tmpdir(), "fc-arch-"))
    try {
      const archive = join(dir, "evil.zip")
      writeFileSync(archive, Buffer.alloc(600))
      const limiter = new ResourceLimiter({ maxArchiveBytes: 500, maxFileBytes: 1_000_000 })
      // Same file passes the general file check but fails as an archive.
      expect(() => limiter.assertFileSize(archive)).not.toThrow()
      expect(() => limiter.assertFileSize(archive, "archive")).toThrow(/archive exceeds/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("reads limits from environment variables", () => {
    const limiter = new ResourceLimiter({
      FORCECODE_MAX_FILE_SIZE: "1024",
      FORCECODE_MAX_ARCHIVE_DEPTH: "2",
      FORCECODE_MAX_EXECUTION_TIME: "1234",
    })
    expect(limiter.limits.maxFileBytes).toBe(1024)
    expect(limiter.limits.maxArchiveDepth).toBe(2)
    expect(limiter.limits.maxExecutionMs).toBe(1234)
  })

  it("falls back to defaults on invalid env values", () => {
    const limiter = new ResourceLimiter({ FORCECODE_MAX_FILE_SIZE: "not-a-number" })
    expect(limiter.limits.maxFileBytes).toBe(DEFAULT_LIMITS.maxFileBytes)
  })
})

describe("ResourceLimiter — decompression bomb guards", () => {
  it("stops extraction once cumulative extracted size is exceeded", () => {
    const limiter = new ResourceLimiter({ maxExtractedBytes: 10_000_000 })
    const guard = limiter.extractor()
    guard.entry(6_000_000, "a.bin")
    guard.entry(3_000_000, "b.bin")
    expect(() => guard.entry(2_000_000, "c.bin")).toThrow(ResourceLimitError)
    try {
      guard.entry(2_000_000, "c.bin")
    } catch (e: any) {
      expect(e.code).toBe("EXTRACTED_SIZE_EXCEEDED")
      expect(e.message).toMatch(/decompression bomb/)
    }
  })

  it("enforces nesting depth", () => {
    const limiter = new ResourceLimiter({ maxArchiveDepth: 3 })
    const guard = limiter.extractor()
    guard.entry(10, "layer3", 3)
    expect(() => guard.entry(10, "layer4", 4)).toThrow(ResourceLimitError)
    try {
      guard.entry(10, "layer5", 5)
    } catch (e: any) {
      expect(e.code).toBe("ARCHIVE_NESTING_TOO_DEEP")
    }
  })

  it("enforces file-count limits", () => {
    const limiter = new ResourceLimiter({ maxArchiveFiles: 3 })
    const guard = limiter.extractor()
    for (let i = 0; i < 3; i++) guard.entry(1, `f${i}`)
    expect(() => guard.entry(1, "f3")).toThrow(ResourceLimitError)
  })

  it("truncates tool output to MAX_OUTPUT_SIZE", () => {
    const limiter = new ResourceLimiter({ maxOutputBytes: 100 })
    const okOut = limiter.truncateOutput("short output")
    expect(okOut.truncated).toBe(false)

    const big = "x".repeat(500)
    const cut = limiter.truncateOutput(big)
    expect(cut.truncated).toBe(true)
    expect(Buffer.byteLength(cut.text, "utf-8")).toBeLessThanOrEqual(104)
  })

  it("flags execution-time overruns", () => {
    const limiter = new ResourceLimiter({ maxExecutionMs: 50 })
    expect(() => limiter.assertExecutionTime(51)).toThrow(/budget/)
    expect(() => limiter.assertExecutionTime(49)).not.toThrow()
  })
})
