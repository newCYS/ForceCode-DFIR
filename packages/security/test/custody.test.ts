import { describe, expect, it } from "bun:test"
import { CustodyKeyStore, CustodyService } from "../src/custody"
import { mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync, mkdirSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

function freshCase(): { dir: string; keysDir: string; cleanup: () => void } {
  const root = mkdtempSync(join(tmpdir(), "fc-custody-"))
  return {
    dir: join(root, "case"),
    keysDir: join(root, "keys"),
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  }
}

describe("Chain of custody — valid chain", () => {
  it("appends keyed chained events and verifies clean", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      svc.append(dir, { action: "evidence_intake", inputHash: "aa".repeat(32) })
      svc.append(dir, { action: "strings_extract", args: { minLen: 4 }, outputHash: "bb".repeat(32) })
      svc.append(dir, { action: "sandbox_execution" })

      const result = svc.verify(dir)
      expect(result.valid).toBe(true)
      expect(result.totalEntries).toBe(3)
      expect(result.verifiedEntries).toBe(3)
      expect(result.legacyEntries).toBe(0)

      // Every v2 event is HMAC-signed with a key ID.
      const raw = readFileSync(join(dir, "custody.jsonl"), "utf-8").trim().split("\n")
      for (const line of raw) {
        const entry = JSON.parse(line)
        expect(entry.v).toBe(2)
        expect(entry.keyId).toMatch(/^ck-/)
        expect(entry.hmac).toMatch(/^[a-f0-9]{64}$/)
      }
    } finally {
      cleanup()
    }
  })

  it("binds each event to the previous one (chaining)", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      const e1 = svc.append(dir, { action: "one" })
      const e2 = svc.append(dir, { action: "two" })
      expect(e2.previousHash).toBe(e1.hash)
      expect(e1.previousHash).toBe("0".repeat(64))
    } finally {
      cleanup()
    }
  })

  it("never exposes key material in entries or errors", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      const entry = svc.append(dir, { action: "x" })
      expect(JSON.stringify(entry)).not.toMatch(/[a-f0-9]{64}.*keyHex|keyHex/i)
      const raw = readFileSync(join(dir, "custody.jsonl"), "utf-8")
      expect(raw.includes("keyHex")).toBe(false)
      expect(raw.includes("key")).toBe(true) // only keyId field name present
      // keyId is an identifier, not the secret:
      const parsed = JSON.parse(raw.trim()) as { keyId: string }
      expect(parsed.keyId.startsWith("ck-")).toBe(true)
    } finally {
      cleanup()
    }
  })
})

describe("Chain of custody — tamper detection", () => {
  it("detects a MODIFIED event (content hash mismatch)", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      svc.append(dir, { action: "intake" })
      svc.append(dir, { action: "scan", outputHash: "cc".repeat(32) })

      const logPath = join(dir, "custody.jsonl")
      const lines = readFileSync(logPath, "utf-8").trim().split("\n")
      const forged = JSON.parse(lines[1]!)
      forged.outputHash = "dd".repeat(32) // attacker edits recorded output hash
      lines[1] = JSON.stringify(forged)
      writeFileSync(logPath, lines.join("\n") + "\n")

      const result = svc.verify(dir)
      expect(result.valid).toBe(false)
      expect(result.reason).toMatch(/content hash mismatch/)
      expect(result.brokenAt).toBe(1)
    } finally {
      cleanup()
    }
  })

  it("detects a DELETED middle event", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      for (let i = 0; i < 3; i++) svc.append(dir, { action: `step-${i}` })

      const logPath = join(dir, "custody.jsonl")
      const lines = readFileSync(logPath, "utf-8").trim().split("\n")
      lines.splice(1, 1) // delete middle event
      writeFileSync(logPath, lines.join("\n") + "\n")

      const result = svc.verify(dir)
      expect(result.valid).toBe(false)
      expect(result.reason).toMatch(/chain broken/)
    } finally {
      cleanup()
    }
  })

  it("detects REORDERED events", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      svc.append(dir, { action: "first" })
      svc.append(dir, { action: "second" })
      svc.append(dir, { action: "third" })

      const logPath = join(dir, "custody.jsonl")
      const lines = readFileSync(logPath, "utf-8").trim().split("\n")
      ;[lines[0], lines[1], lines[2]] = [lines[1], lines[0], lines[2]]
      writeFileSync(logPath, lines.join("\n") + "\n")

      expect(svc.verify(dir).valid).toBe(false)
    } finally {
      cleanup()
    }
  })

  it("detects UNAUTHORIZED events signed with a foreign key", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svcA = new CustodyService({ keysDir })
      svcA.append(dir, { action: "legit" })

      // Attacker with their OWN keystore forges a chain-consistent entry.
      const attackerRoot = mkdtempSync(join(tmpdir(), "fc-attacker-"))
      const svcB = new CustodyService({ keysDir: join(attackerRoot, "keys") })
      const raw = readFileSync(join(dir, "custody.jsonl"), "utf-8").trim()
      const last = JSON.parse(raw.split("\n")[raw.split("\n").length - 1]!)
      void svcB
      // Hand-craft an entry whose previousHash matches but is signed by B's key.
      // NOTE: the content hash must be computed over the entry WITHOUT its own
      // hash/hmac fields (same canonicalization as CustodyService.verify).
      const { canonicalJson } = require("../src/custody") as typeof import("../src/custody")
      const { createHash, createHmac } = require("crypto") as typeof import("crypto")
      const forgedBody = {
        v: 2,
        timestamp: new Date().toISOString(),
        actor: "attacker",
        action: "forge",
        args: {},
        inputHash: "none",
        outputHash: "none",
        previousHash: last.hash,
        keyId: svcB.keyStore.activeKeyId(),
      }
      const forged = { ...forgedBody, hash: "" }
      forged.hash = createHash("sha256").update(canonicalJson(forgedBody)).digest("hex")
      const attackerKey = Buffer.from(
        JSON.parse(readFileSync(join(attackerRoot, "keys", "custody-keys.json"), "utf-8")).keys[forged.keyId].keyHex,
        "hex",
      )
      const full = { ...forged, hmac: createHmac("sha256", attackerKey).update(forged.hash).digest("hex") }
      appendFileSync(join(dir, "custody.jsonl"), JSON.stringify(full) + "\n")

      const result = svcA.verify(dir)
      expect(result.valid).toBe(false)
      expect(result.reason).toMatch(/unknown custody key|signature verification failed/)
      rmSync(attackerRoot, { recursive: true, force: true })
    } finally {
      cleanup()
    }
  })

  it("rejects events whose HMAC does not match (signature verification failed)", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      svc.append(dir, { action: "real" })
      const logPath = join(dir, "custody.jsonl")
      const lines = readFileSync(logPath, "utf-8").trim().split("\n")
      const entry = JSON.parse(lines[0]!)
      entry.hmac = "f".repeat(64)
      lines[0] = JSON.stringify(entry)
      writeFileSync(logPath, lines.join("\n") + "\n")

      const result = svc.verify(dir)
      expect(result.valid).toBe(false)
      expect(result.reason).toMatch(/signature verification failed/)
    } finally {
      cleanup()
    }
  })

  it("fails closed on corrupt JSON lines", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      svc.append(dir, { action: "ok" })
      appendFileSync(join(dir, "custody.jsonl"), "{not-json\n")
      const result = svc.verify(dir)
      expect(result.valid).toBe(false)
      expect(result.reason).toMatch(/valid JSON/)
    } finally {
      cleanup()
    }
  })
})

describe("Chain of custody — key rotation & legacy", () => {
  it("rotation keeps historical events verifiable", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const store = new CustodyKeyStore({ keysDir })
      const svc = new CustodyService(store)
      svc.append(dir, { action: "before_rotation" })
      const oldKeyId = store.activeKeyId()

      const newKeyId = store.rotate()
      expect(newKeyId).not.toBe(oldKeyId)
      svc.append(dir, { action: "after_rotation" })

      const result = svc.verify(dir)
      expect(result.valid).toBe(true)
      expect(result.totalEntries).toBe(2)

      const entries = readFileSync(join(dir, "custody.jsonl"), "utf-8").trim().split("\n").map((l) => JSON.parse(l))
      expect(entries[0].keyId).toBe(oldKeyId)
      expect(entries[1].keyId).toBe(newKeyId)
    } finally {
      cleanup()
    }
  })

  it("legacy unkeyed (v1) entries are linkage-checked and reported separately", () => {
    const { dir, keysDir, cleanup } = freshCase()
    try {
      const svc = new CustodyService({ keysDir })
      // Simulate legacy v1 entries exactly as produced by the old exec.ts.
      const { createHash } = require("crypto") as typeof import("crypto")
      const mkV1 = (action: string, previousHash: string) => {
        const e: any = { timestamp: new Date().toISOString(), tool: action, args: {}, inputHash: "none", outputHash: "none", operator: "legacy", previousHash, hash: "" }
        e.hash = createHash("sha256").update(JSON.stringify({ ...e, hash: undefined })).digest("hex")
        return e
      }
      const e1 = mkV1("old-tool-1", "0".repeat(64))
      const e2 = mkV1("old-tool-2", e1.hash)
      mkdirSync(dir, { recursive: true })
      appendFileSync(join(dir, "custody.jsonl"), JSON.stringify(e1) + "\n" + JSON.stringify(e2) + "\n")

      const result = svc.verify(dir)
      expect(result.valid).toBe(true)
      expect(result.legacyEntries).toBe(2)
      expect(result.verifiedEntries).toBe(0)

      // But tampering with a legacy entry must still be caught via linkage/hash.
      const logPath = join(dir, "custody.jsonl")
      const lines = readFileSync(logPath, "utf-8").trim().split("\n")
      const forged = JSON.parse(lines[0])
      forged.tool = "evil-replaced"
      lines[0] = JSON.stringify(forged)
      writeFileSync(logPath, lines.join("\n") + "\n")
      expect(svc.verify(dir).valid).toBe(false)
    } finally {
      cleanup()
    }
  })

  it("supports env-injected signing key (air-gapped deployments)", () => {
    const { dir, cleanup } = freshCase()
    try {
      const envKey = "ab".repeat(32)
      const env = { FORCECODE_CUSTODY_KEY: envKey }
      const svc = new CustodyService({ keysDir: join(tmpdir(), "unused-" + Date.now()), env })
      svc.append(dir, { action: "env-signed" })
      expect(svc.keyStore.activeKeyId().startsWith("env-")).toBe(true)
      expect(svc.verify(dir).valid).toBe(true)

      // Wrong env key fails signature verification.
      const wrongEnv = { FORCECODE_CUSTODY_KEY: "cd".repeat(32), FORCECODE_CUSTODY_KEYS_DIR: join(tmpdir(), "also-unused") }
      const verifier = new CustodyService({ keysDir: join(tmpdir(), "verifier-unused"), env: wrongEnv })
      // Verifier has no access to original key -> unknown custody key
      expect(verifier.verify(dir).valid).toBe(false)
    } finally {
      cleanup()
    }
  })
})
