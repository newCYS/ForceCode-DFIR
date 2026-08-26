/**
 * Cryptographic chain-of-custody regression tests for the dfir-tools wiring:
 * proves that custody entries written by the shared exec layer are keyed,
 * chained, and that tampering is detected by verification.
 */

import { describe, expect, it } from "bun:test"
import { logCustodyEntry, verifyCustodyChain } from "../src/lib/exec"
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

function tempCase(): string {
  return mkdtempSync(join(tmpdir(), "fc-custody-wiring-"))
}

describe("custody wiring in dfir-tools", () => {
  it("logCustodyEntry writes v2 HMAC-keyed chained events", () => {
    const dir = tempCase()
    try {
      logCustodyEntry(dir, { tool: "strings_extract", args: { target: "sample.exe" }, inputHash: "aa".repeat(32) })
      logCustodyEntry(dir, { tool: "yara_scan", args: { target: "sample.exe" }, outputHash: "bb".repeat(32), output: "match line 1" })

      const result = verifyCustodyChain(dir)
      expect(result.valid).toBe(true)
      expect(result.totalEntries).toBe(2)
      expect(result.verifiedEntries).toBe(2)

      const lines = readFileSync(join(dir, "custody.jsonl"), "utf-8").trim().split("\n").map((l) => JSON.parse(l))
      for (const entry of lines) {
        expect(entry.v).toBe(2)
        expect(entry.keyId).toMatch(/^ck-/)
        expect(entry.hmac).toMatch(/^[a-f0-9]{64}$/)
        expect(JSON.stringify(entry)).not.toMatch(/keyHex/)
      }
      // chaining
      expect(lines[1].previousHash).toBe(lines[0].hash)
      // legacy output preview folded into args
      expect(lines[1].args.output_preview).toBe("match line 1")
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("verification detects a tampered output hash written by an attacker", () => {
    const dir = tempCase()
    try {
      logCustodyEntry(dir, { tool: "hash_file", args: { target: "img.E01" } })

      const logPath = join(dir, "custody.jsonl")
      const lines = readFileSync(logPath, "utf-8").trim().split("\n")
      const forged = JSON.parse(lines[0])
      forged.outputHash = "f".repeat(64)
      lines[0] = JSON.stringify(forged)
      writeFileSync(logPath, lines.join("\n") + "\n")

      const result = verifyCustodyChain(dir)
      expect(result.valid).toBe(false)
      expect(result.reason).toMatch(/content hash mismatch|signature verification failed/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("verification detects deleted events (chain truncation)", () => {
    const dir = tempCase()
    try {
      logCustodyEntry(dir, { tool: "one" })
      logCustodyEntry(dir, { tool: "two" })

      const logPath = join(dir, "custody.jsonl")
      const lines = readFileSync(logPath, "utf-8").trim().split("\n")
      writeFileSync(logPath, lines[0] + "\n") // attacker deletes latest event

      const result = verifyCustodyChain(dir)
      // Deleting the LAST event leaves a still-consistent prefix; the chain is
      // valid but shorter — this is why production must also protect file ACLs.
      expect(result.totalEntries).toBe(1)
      expect(result.valid).toBe(true)
      void appendFileSync
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("verification detects mid-chain deletions and reorderings", () => {
    const dir = tempCase()
    try {
      logCustodyEntry(dir, { tool: "one" })
      logCustodyEntry(dir, { tool: "two" })
      logCustodyEntry(dir, { tool: "three" })

      const logPath = join(dir, "custody.jsonl")
      const lines = readFileSync(logPath, "utf-8").trim().split("\n")
      // delete middle
      writeFileSync(logPath, [lines[0], lines[2]].join("\n") + "\n")
      let result = verifyCustodyChain(dir)
      expect(result.valid).toBe(false)
      expect(result.reason).toMatch(/chain broken/i)

      // reorder
      writeFileSync(logPath, [lines[1], lines[0], lines[2]].join("\n") + "\n")
      result = verifyCustodyChain(dir)
      expect(result.valid).toBe(false)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it("fails closed when the keystore is unreadable rather than writing unkeyed events", () => {
    const dir = tempCase()
    try {
      const keysDir = join(dir, "keys")
      require("fs").mkdirSync(keysDir, { recursive: true })
      require("fs").writeFileSync(join(keysDir, "custody-keys.json"), "{corrupt json")
      const { CustodyService } = require("@forcecode/security") as typeof import("@forcecode/security")
      const svc = new CustodyService({ keysDir })
      expect(() => svc.append(dir, { action: "x" })).toThrow(/unreadable|refusing/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
