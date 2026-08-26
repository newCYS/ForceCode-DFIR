/**
 * ForceCode DFIR — Cryptographic Chain of Custody (v2).
 *
 * Upstream ForceCode chained custody events with a plain SHA-256 link. A plain
 * hash proves integrity of the chain but NOT authenticity: anyone who can
 * write to custody.jsonl can recompute the whole chain. This service adds:
 *
 *   - keyed HMAC-SHA256 over each event hash (authenticity / non-repudiation
 *     for holders of the custody key)
 *   - key identifiers + rotation (verify() resolves the right key per event)
 *   - tamper detection for modified, deleted, reordered and unauthorized events
 *   - structured verification results suitable for API/CLI consumption
 *   - backward-compatible reading of legacy v1 (unkeyed) entries, which are
 *     still linkage-checked but reported separately in `legacyEntries`
 *
 * Event shape (v2):
 * {
 *   v: 2, timestamp, actor, action, args, inputHash, outputHash,
 *   previousHash,            // sha256 of previous event's full record
 *   keyId,                   // which custody key signed this event
 *   hash,                    // sha256(canonical(event without hash/hmac))
 *   hmac                     // HMAC-SHA256(key[keyId], hash)
 * }
 *
 * Key storage: FORCECODE_CUSTODY_KEYS_DIR (default ~/.forcecode/keys) contains
 * custody-keys.json mapping key IDs to generated 256-bit keys, plus an active
 * pointer. Keys are generated locally, never transmitted, never logged, and
 * never included in reports or API responses. Rotation = generate new active
 * key; old keys are retained so historical events remain verifiable. See
 * docs/SANDBOX-MODEL.md ("Custody key management").
 */

import { createHash, createHmac, randomBytes } from "crypto"
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "fs"
import { join } from "path"

export interface CustodyEvent {
  /** ISO-8601; defaults to now when omitted. */
  timestamp?: string
  actor?: string
  action: string // tool name or operation id
  args?: Record<string, unknown>
  inputHash?: string
  outputHash?: string
}

export interface CustodyEntry extends CustodyEvent {
  v: 1 | 2
  previousHash: string
  /** Present on v2 */
  keyId?: string
  hash: string
  /** Present on v2 */
  hmac?: string
}

export interface CustodyVerification {
  valid: boolean
  totalEntries: number
  verifiedEntries: number
  legacyEntries: number
  reason?: string
  eventId?: string
  brokenAt?: number
}

const GENESIS_HASH = "0".repeat(64)

interface KeyStoreData {
  active: string
  keys: Record<string, { created: string; keyHex: string }>
}

export interface CustodyKeyStoreOptions {
  keysDir?: string
  env?: Record<string, string | undefined>
}

/**
 * Manages custody signing keys. The store is created lazily on first write;
 * a fresh installation generates its first key automatically so custody is
 * protected from the very first event without operator setup.
 */
export class CustodyKeyStore {
  private readonly keysDir: string
  private readonly env: Record<string, string | undefined>

  constructor(options: CustodyKeyStoreOptions = {}) {
    this.env = options.env ?? process.env
    this.keysDir =
      options.keysDir ??
      this.env.FORCECODE_CUSTODY_KEYS_DIR ??
      join(this.env.USERPROFILE || this.env.HOME || ".", ".forcecode", "keys")
  }

  get path(): string {
    return join(this.keysDir, "custody-keys.json")
  }

  /** Active signing key ID, generating the keystore if needed. */
  activeKeyId(): string {
    const data = this.load()
    return data.active
  }

  getKey(keyId: string): Buffer | undefined {
    // Environment-provided single key (air-gapped deployments may inject it).
    const envKey = this.env.FORCECODE_CUSTODY_KEY
    if (envKey && keyId === this.envKeyId()) return Buffer.from(envKey, "hex")
    const data = this.load()
    const hex = data.keys[keyId]?.keyHex
    return hex ? Buffer.from(hex, "hex") : undefined
  }

  /** Deterministic key ID when FORCECODE_CUSTODY_KEY is injected via env. */
  envKeyId(): string {
    const raw = this.env.FORCECODE_CUSTODY_KEY || ""
    return `env-${createHash("sha256").update(raw).digest("hex").slice(0, 12)}`
  }

  hasAnyKeyMaterial(): boolean {
    return Boolean(this.env.FORCECODE_CUSTODY_KEY) || existsSync(this.path)
  }

  /** Generate a fresh key and make it active (rotation). Returns the new key ID. */
  rotate(): string {
    const data = this.load()
    const keyId = `ck-${new Date().toISOString().slice(0, 10).replace(/-/g, "")}-${randomBytes(4).toString("hex")}`
    data.keys[keyId] = { created: new Date().toISOString(), keyHex: randomBytes(32).toString("hex") }
    data.active = keyId
    this.save(data)
    return keyId
  }

  listKeyIds(): string[] {
    return Object.keys(this.load().keys)
  }

  private load(): KeyStoreData {
    const envKey = this.env.FORCECODE_CUSTODY_KEY
    if (!existsSync(this.path)) {
      if (envKey) {
        return { active: this.envKeyId(), keys: {} }
      }
      const keyId = `ck-${new Date().toISOString().slice(0, 10).replace(/-/g, "")}-${randomBytes(4).toString("hex")}`
      const fresh: KeyStoreData = {
        active: keyId,
        keys: { [keyId]: { created: new Date().toISOString(), keyHex: randomBytes(32).toString("hex") } },
      }
      this.save(fresh)
      return fresh
    }
    try {
      const parsed = JSON.parse(readFileSync(this.path, "utf-8")) as KeyStoreData
      if (envKey && !parsed.keys[this.envKeyId()]) {
        // Env-injected key participates alongside file keys but never persists.
        return { ...parsed, active: parsed.active }
      }
      return parsed
    } catch {
      throw new Error(`custody key store at ${this.path} is unreadable — refusing to sign events with unknown keys`)
    }
  }

  private save(data: KeyStoreData): void {
    mkdirSync(this.keysDir, { recursive: true })
    // Restrictive on POSIX; Windows relies on profile directory ACLs (documented).
    writeFileSync(this.path, JSON.stringify(data, null, 2), { mode: 0o600 })
  }
}

/** Stable JSON serialization (sorted object keys, no whitespace). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`
  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj).sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`
}

function computeEventHash(entry: Omit<CustodyEntry, "hash" | "hmac">): string {
  return createHash("sha256").update(canonicalJson(entry)).digest("hex")
}

function computeHmac(key: Buffer, eventHash: string): string {
  return createHmac("sha256", key).update(eventHash).digest("hex")
}

/**
 * Append-only cryptographic custody log rooted at <caseDir>/custody.jsonl.
 * Compatible with the legacy (v1) log produced by earlier ForceCode builds:
 * legacy entries remain readable/linkage-verifiable, new writes are always v2.
 */
export class CustodyService {
  private readonly keys: CustodyKeyStore
  private readonly env: Record<string, string | undefined>

  constructor(keysOrOptions?: CustodyKeyStore | CustodyKeyStoreOptions) {
    this.keys = keysOrOptions instanceof CustodyKeyStore ? keysOrOptions : new CustodyKeyStore(keysOrOptions ?? {})
    this.env = keysOrOptions instanceof CustodyKeyStore ? process.env : (keysOrOptions?.env ?? process.env)
  }

  get keyStore(): CustodyKeyStore {
    return this.keys
  }

  append(caseDir: string, event: CustodyEvent): CustodyEntry {
    const previousHash = this.lastHash(caseDir)
    const keyId = this.resolveSigningKeyId()
    const key = this.keys.getKey(keyId)
    if (!key) throw new Error(`custody key '${keyId}' unavailable`)

    const base = {
      v: 2 as const,
      timestamp: event.timestamp ?? new Date().toISOString(),
      actor: event.actor ?? process.env.USERNAME ?? process.env.USER ?? "unknown",
      action: event.action,
      args: event.args ?? {},
      inputHash: event.inputHash ?? "none",
      outputHash: event.outputHash ?? "none",
      previousHash,
      keyId,
    }
    const hash = computeEventHash(base)
    const entry: CustodyEntry = { ...base, hash, hmac: computeHmac(key, hash) }

    mkdirSync(caseDir, { recursive: true })
    appendFileSync(join(caseDir, "custody.jsonl"), JSON.stringify(entry) + "\n")
    return entry
  }

  /**
   * Verify the full custody chain of a case. Structured result — callers (CLI,
   * API, SIEM sink) render it; this layer never throws for tampered logs.
   */
  verify(caseDir: string): CustodyVerification {
    const logPath = join(caseDir, "custody.jsonl")
    if (!existsSync(logPath)) return { valid: true, totalEntries: 0, verifiedEntries: 0, legacyEntries: 0 }
    const content = readFileSync(logPath, "utf-8").trim()
    if (!content) return { valid: true, totalEntries: 0, verifiedEntries: 0, legacyEntries: 0 }

    const lines = content.split("\n")
    let expectedPrevious = GENESIS_HASH
    let legacyEntries = 0

    for (let i = 0; i < lines.length; i++) {
      let entry: CustodyEntry
      try {
        entry = JSON.parse(lines[i])
      } catch {
        return fail(lines.length, i, "entry is not valid JSON", undefined)
      }

      // 1) Linkage: detects deletions, reordering and truncation.
      if (entry.previousHash !== expectedPrevious) {
        return fail(
          lines.length,
          i,
          "chain broken: previousHash does not match prior event (event deleted, inserted or reordered)",
          entry.hash,
        )
      }

      // 2) Content hash: detects modification of any field.
      const { hash, hmac, ...rest } = entry
      void hmac
      if (entry.v === 2) {
        const recomputed = computeEventHash(rest as Omit<CustodyEntry, "hash" | "hmac">)
        if (recomputed !== hash) {
          return fail(lines.length, i, "content hash mismatch: event was modified after signing", entry.hash)
        }
      } else {
        // Legacy v1 entries were hashed with insertion-order JSON.stringify
        // (see upstream exec.ts); verify with the same algorithm.
        const legacyRecomputed = createHash("sha256")
          .update(JSON.stringify({ ...(rest as Record<string, unknown>), hash: undefined }))
          .digest("hex")
        if (legacyRecomputed !== hash) {
          return fail(lines.length, i, "content hash mismatch: event was modified after signing", entry.hash)
        }
        legacyEntries++
        expectedPrevious = hash!
        continue
      }

      // 3) Authenticity (v2 only): HMAC under the recorded key.
      const key = this.keys.getKey(entry.keyId!)
      if (!key) {
        return fail(lines.length, i, `unknown custody key '${entry.keyId}': event not signed by a trusted key`, entry.hash)
      }
      if (computeHmac(key, hash) !== hmac) {
        return fail(lines.length, i, "signature verification failed: HMAC does not match event hash", entry.hash)
      }

      expectedPrevious = hash!
    }

    return {
      valid: true,
      totalEntries: lines.length,
      verifiedEntries: lines.length - legacyEntries,
      legacyEntries,
    }
  }

  private resolveSigningKeyId(): string {
    if (this.env.FORCECODE_CUSTODY_KEY) return this.keys.envKeyId()
    return this.keys.activeKeyId()
  }

  private lastHash(caseDir: string): string {
    const logPath = join(caseDir, "custody.jsonl")
    if (!existsSync(logPath)) return GENESIS_HASH
    const content = readFileSync(logPath, "utf-8").trim()
    if (!content) return GENESIS_HASH
    const lastLine = content.split("\n")[content.split("\n").length - 1]
    try {
      return JSON.parse(lastLine).hash || GENESIS_HASH
    } catch {
      return GENESIS_HASH
    }
  }
}

function fail(total: number, index: number, reason: string, eventId?: string): CustodyVerification {
  return {
    valid: false,
    totalEntries: total,
    verifiedEntries: index,
    legacyEntries: 0,
    reason,
    eventId,
    brokenAt: index,
  }
}
