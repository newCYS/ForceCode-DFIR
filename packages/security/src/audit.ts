/**
 * ForceCode DFIR — AuditService.
 *
 * Append-only, hash-chained audit trail for security-sensitive actions.
 * Events record WHO did WHAT to WHICH resource with WHICH result — never
 * secret material. Detail payloads pass through redaction that strips
 * credential-looking strings before persistence.
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync } from "fs"
import { join } from "path"
import { createHash, createHmac, randomBytes } from "crypto"
import { canonicalJson } from "./custody"

export type AuditAction =
  | "login"
  | "logout"
  | "case_access"
  | "case_created"
  | "permission_change"
  | "evidence_import"
  | "evidence_export"
  | "sandbox_execution"
  | "host_execution_blocked"
  | "llm_provider_request"
  | "external_api_request"
  | "custody_operation"
  | "report_generated"
  | "admin_change"

export interface AuditEvent {
  timestamp: string
  actor: string
  action: AuditAction | string
  resource: string
  caseId?: string
  result: "allow" | "deny" | "error"
  correlationId: string
  details?: Record<string, unknown>
  hash?: string
  previousHash?: string
}

export interface AuditQuery {
  actor?: string
  action?: string
  caseId?: string
  result?: "allow" | "deny" | "error"
  since?: string
  limit?: number
}

const SECRET_PATTERNS: RegExp[] = [
  /(?:api[_-]?key|apikey|secret|token|password|authorization)["\s:=]+["']?[A-Za-z0-9._\-+/=]{8,}/gi,
  /\b(?:sk|pk)-[A-Za-z0-9]{16,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bghp_[A-Za-z0-9]{20,}\b/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
]

/** Best-effort scrubbing of credential-looking content from audit payloads. */
export function redactSecrets(value: unknown): unknown {
  const scrubString = (s: string) => {
    let out = s
    for (const pattern of SECRET_PATTERNS) out = out.replace(pattern, "[REDACTED]")
    return out
  }
  if (typeof value === "string") return scrubString(value)
  if (Array.isArray(value)) return value.map(redactSecrets)
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, redactSecrets(v)]))
  }
  return value
}

const GENESIS = "0".repeat(64)

export interface AuditServiceOptions {
  /** Directory holding audit.jsonl. Default ~/.forcecode/audit */
  dir?: string
  /** HMAC key ID+material for tamper-evidence. Optional but recommended. */
  signingKey?: Buffer
  env?: Record<string, string | undefined>
}

export class AuditService {
  private readonly file: string
  private readonly signingKey?: Buffer

  constructor(options: AuditServiceOptions = {}) {
    const env = options.env ?? process.env
    const dir = options.dir ?? env.FORCECODE_AUDIT_DIR ?? join(env.USERPROFILE || env.HOME || ".", ".forcecode", "audit")
    this.file = join(dir, "audit.jsonl")
    this.signingKey = options.signingKey ?? (env.FORCECODE_AUDIT_KEY ? Buffer.from(env.FORCECODE_AUDIT_KEY, "hex") : undefined)
  }

  log(event: Omit<AuditEvent, "timestamp" | "hash" | "previousHash" | "correlationId"> & { correlationId?: string; timestamp?: string }): AuditEvent {
    const full: AuditEvent = {
      ...event,
      details: event.details ? (redactSecrets(event.details) as Record<string, unknown>) : undefined,
      timestamp: event.timestamp ?? new Date().toISOString(),
      correlationId: event.correlationId ?? randomBytes(8).toString("hex"),
      previousHash: this.lastHash(),
    }
    const payload = { ...full }
    delete payload.hash
    const body = canonicalJson(payload)
    let record = `${body}`
    if (this.signingKey) {
      const mac = createHmac("sha256", this.signingKey).update(body).digest("hex")
      record = JSON.stringify({ ...payload, hmac: mac })
    } else {
      record = JSON.stringify({ ...payload })
    }
    // Chain hash covers the serialized record (with hmac when present).
    ;(full as AuditEvent & { hash?: string }).hash = createHash("sha256").update(record).digest("hex")
    mkdirSync(join(this.file, ".."), { recursive: true })
    appendFileSync(this.file, JSON.stringify({ ...(JSON.parse(record)), hash: (full as any).hash }) + "\n")
    return full
  }

  query(filter: AuditQuery = {}): AuditEvent[] {
    if (!existsSync(this.file)) return []
    const events = readFileSync(this.file, "utf-8")
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as AuditEvent)
      .filter((e) => (!filter.actor || e.actor === filter.actor))
      .filter((e) => (!filter.action || e.action === filter.action))
      .filter((e) => (!filter.caseId || e.caseId === filter.caseId))
      .filter((e) => (!filter.result || e.result === filter.result))
      .filter((e) => (!filter.since || e.timestamp >= filter.since))
      .slice(-(filter.limit ?? 1000))
    return events
  }

  /**
   * Verify the internal chain of the audit log itself. Detects modification,
   * deletion or reordering of audit records.
   */
  verify(): { valid: boolean; totalEntries: number; brokenAt?: number; reason?: string } {
    if (!existsSync(this.file)) return { valid: true, totalEntries: 0 }
    const lines = readFileSync(this.file, "utf-8").split("\n").filter(Boolean)
    let expectedPrevious = GENESIS
    for (let i = 0; i < lines.length; i++) {
      let entry: AuditEvent & { hmac?: string }
      try {
        entry = JSON.parse(lines[i])
      } catch {
        return { valid: false, totalEntries: lines.length, brokenAt: i, reason: "invalid JSON" }
      }
      const { hash, hmac, ...rest } = entry
      void hmac
      if ((rest as AuditEvent).previousHash !== expectedPrevious) {
        return { valid: false, totalEntries: lines.length, brokenAt: i, reason: "chain broken (record deleted/reordered/modified)" }
      }
      const recomputed = createHash("sha256")
        .update(JSON.stringify(hmac ? { ...rest, hmac } : rest))
        .digest("hex")
      if (recomputed !== hash) {
        return { valid: false, totalEntries: lines.length, brokenAt: i, reason: "record hash mismatch (modified)" }
      }
      expectedPrevious = hash!
    }
    return { valid: true, totalEntries: lines.length }
  }

  private lastHash(): string {
    if (!existsSync(this.file)) return GENESIS
    const lines = readFileSync(this.file, "utf-8").split("\n").filter(Boolean)
    if (lines.length === 0) return GENESIS
    try {
      return (JSON.parse(lines[lines.length - 1]!) as { hash?: string }).hash || GENESIS
    } catch {
      return GENESIS
    }
  }
}
