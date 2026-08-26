/**
 * ForceCode DFIR — SIEM / SOC integration bus.
 *
 * Generic, sink-based event delivery. First-class sinks:
 *   - WebhookSink       generic JSON webhooks (HMAC-SHA256 signed)
 *   - SplunkHecSink     Splunk HTTP Event Collector
 *   - SentinelSink      Microsoft Sentinel (Log Analytics ingestion API shape)
 *   - TheHiveSink       TheHive alert API
 *
 * Delivery is asynchronous and resilient: failures are spooled to a local
 * queue file and retried with backoff via ResilientHttpClient. Sink secrets
 * come from env references — never from code or logs.
 */

import { createHmac, randomUUID } from "crypto"
import { appendFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "fs"
import { join } from "path"
import { ResilientHttpClient } from "./http"

export type ForceCodeEventType =
  | "case_created"
  | "ioc_discovered"
  | "suspicious_artifact"
  | "malware_detected"
  | "investigation_completed"
  | "high_severity_finding"
  | "custody_violation"
  | "sandbox_violation"
  | "analyst_action"

export interface ForceCodeEvent {
  type: ForceCodeEventType
  /** ISO-8601 */
  timestamp: string
  severity: "info" | "low" | "medium" | "high" | "critical"
  caseId?: string
  actor?: string
  summary: string
  details?: Record<string, unknown>
}

export interface SinkDeliveryResult {
  sink: string
  delivered: boolean
  status?: number
  error?: string
}

export interface EventSink {
  readonly name: string
  deliver(event: ForceCodeEvent): Promise<SinkDeliveryResult>
}

// ---------------------------------------------------------------------------
// Generic webhook
// ---------------------------------------------------------------------------

export interface WebhookSinkOptions {
  url: string
  /** Env-var NAME holding the HMAC signing secret ("env:X" reference). */
  signingSecretEnv?: string
  timeoutMs?: number
  fetchImpl?: typeof fetch
  sleepImpl?: (ms: number) => Promise<void>
}

export class WebhookSink implements EventSink {
  readonly name = "webhook"
  private http: ResilientHttpClient

  constructor(private options: WebhookSinkOptions) {
    this.http = new ResilientHttpClient({
      provider: this.name,
      timeoutMs: options.timeoutMs ?? 10_000,
      maxRetries: 3,
      fetchImpl: options.fetchImpl,
      sleepImpl: options.sleepImpl,
    })
  }

  async deliver(event: ForceCodeEvent): Promise<SinkDeliveryResult> {
    const body = JSON.stringify({ source: "forcecode-dfir", ...event })
    const headers: Record<string, string> = { "Content-Type": "application/json", "X-ForceCode-Event-Type": event.type }
    const secretRef = this.options.signingSecretEnv
    if (secretRef) {
      const secret = process.env[secretRef.startsWith("env:") ? secretRef.slice(4) : secretRef]
      if (!secret) return { sink: this.name, delivered: false, error: `signing secret '${secretRef}' not configured` }
      headers["X-ForceCode-Signature"] = `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`
    }
    try {
      const res = await this.http.request("POST", this.options.url, { headers, body })
      return { sink: this.name, delivered: true, status: res.status }
    } catch (error: any) {
      return { sink: this.name, delivered: false, status: (error as any)?.status, error: (error as any)?.message ?? "delivery failed" }
    }
  }
}

// ---------------------------------------------------------------------------
// Splunk HEC
// ---------------------------------------------------------------------------

export class SplunkHecSink implements EventSink {
  readonly name = "splunk_hec"
  private http: ResilientHttpClient

  constructor(
    private options: { hecUrl: string; tokenEnv: string; index?: string; source?: string; fetchImpl?: typeof fetch; sleepImpl?: (ms: number) => Promise<void> },
  ) {
    this.http = new ResilientHttpClient({ provider: this.name, maxRetries: 3, fetchImpl: options.fetchImpl, sleepImpl: options.sleepImpl })
  }

  async deliver(event: ForceCodeEvent): Promise<SinkDeliveryResult> {
    const token = process.env[this.options.tokenEnv]
    if (!token) return { sink: this.name, delivered: false, error: `token env '${this.options.tokenEnv}' not set` }
    const payload = JSON.stringify({
      time: Math.floor(new Date(event.timestamp).getTime() / 1000),
      index: this.options.index,
      source: this.options.source ?? "forcecode-dfir",
      sourcetype: "forcecode:event",
      event,
    })
    try {
      const res = await this.http.request("POST", `${this.options.hecUrl.replace(/\/$/, "")}/services/collector/event`, {
        headers: { Authorization: `Splunk ${token}`, "Content-Type": "application/json" },
        body: payload,
      })
      return { sink: this.name, delivered: true, status: res.status }
    } catch (error: any) {
      return { sink: this.name, delivered: false, status: (error as any)?.status, error: (error as any)?.message ?? "delivery failed" }
    }
  }
}

// ---------------------------------------------------------------------------
// Microsoft Sentinel (Log Analytics DCR-style ingestion)
// ---------------------------------------------------------------------------

export class SentinelSink implements EventSink {
  readonly name = "sentinel"
  private http: ResilientHttpClient

  constructor(
    private options: {
      /** Full Data Collection Rule endpoint (logs ingestion URI). */
      dcrEndpoint: string
      /** Immutable DCR ID. */
      dcrImmutableId: string
      /** Stream name, e.g. Custom-ForceCodeEvents_CL */
      streamName: string
      bearerTokenProvider?: () => string | undefined
      fetchImpl?: typeof fetch
      sleepImpl?: (ms: number) => Promise<void>
    },
  ) {
    this.http = new ResilientHttpClient({ provider: this.name, maxRetries: 3, fetchImpl: options.fetchImpl, sleepImpl: options.sleepImpl })
  }

  async deliver(event: ForceCodeEvent): Promise<SinkDeliveryResult> {
    const token = this.options.bearerTokenProvider?.()
    if (!token) return { sink: this.name, delivered: false, error: "bearer token provider returned no token" }
    try {
      const res = await this.http.request("POST", this.options.dcrEndpoint, {
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "X-TimeGenerated": event.timestamp,
          "DCR-Immutable-Id": this.options.dcrImmutableId,
          "Streaming-Ingestion-Key": this.options.streamName,
        },
        body: JSON.stringify([event]),
      })
      return { sink: this.name, delivered: true, status: res.status }
    } catch (error: any) {
      return { sink: this.name, delivered: false, status: (error as any)?.status, error: (error as any)?.message ?? "delivery failed" }
    }
  }
}

// ---------------------------------------------------------------------------
// TheHive
// ---------------------------------------------------------------------------

export class TheHiveSink implements EventSink {
  readonly name = "thehive"
  private http: ResilientHttpClient

  constructor(private options: { baseUrl: string; apiKeyEnv: string; fetchImpl?: typeof fetch; sleepImpl?: (ms: number) => Promise<void> }) {
    this.http = new ResilientHttpClient({ provider: this.name, maxRetries: 3, fetchImpl: options.fetchImpl, sleepImpl: options.sleepImpl })
  }

  async deliver(event: ForceCodeEvent): Promise<SinkDeliveryResult> {
    const key = process.env[this.options.apiKeyEnv]
    if (!key) return { sink: this.name, delivered: false, error: `api key env '${this.options.apiKeyEnv}' not set` }
    const alert = {
      type: "forcecode",
      source: "forcecode-dfir",
      sourceRef: randomUUID(),
      title: `[${event.severity.toUpperCase()}] ${event.summary}`,
      description: JSON.stringify(event.details ?? {}, null, 2) || event.summary,
      severity: severityToTheHive(event.severity),
      date: new Date(event.timestamp).getTime(),
      tags: ["forcecode", event.type],
      status: "New",
    }
    try {
      const res = await this.http.request("POST", `${this.options.baseUrl.replace(/\/$/, "")}/api/v1/alert`, {
        headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
        body: JSON.stringify(alert),
      })
      return { sink: this.name, delivered: true, status: res.status }
    } catch (error: any) {
      return { sink: this.name, delivered: false, status: (error as any)?.status, error: (error as any)?.message ?? "delivery failed" }
    }
  }
}

function severityToTheHive(severity: ForceCodeEvent["severity"]): number {
  switch (severity) {
    case "info":
      return 1
    case "low":
      return 2
    case "medium":
      return 3
    case "high":
      return 4
    case "critical":
      return 4 // TheHive caps at 4 ("critical" maps to High+tags)
  }
}

// ---------------------------------------------------------------------------
// Bus + durable spool
// ---------------------------------------------------------------------------

export interface EventBusOptions {
  sinks: EventSink[]
  /** Directory for the retry spool. Default ~/.forcecode/events */
  spoolDir?: string
  maxSpoolSize?: number
  now?: () => number
}

export class EventBus {
  private readonly spoolFile?: string

  constructor(private readonly options: EventBusOptions) {
    if (options.spoolDir) {
      this.spoolFile = join(options.spoolDir, "spool.jsonl")
    }
  }

  /**
   * Fan an event out to every sink. Failures are spooled for later replay via
   * flushSpool(). Never throws — integration failures must not break analysis.
   */
  async publish(event: ForceCodeEvent): Promise<SinkDeliveryResult[]> {
    const results = await Promise.all(this.options.sinks.map((s) => s.deliver(event)))
    if (this.spoolFile) {
      for (const result of results) {
        if (!result.delivered) this.spool(event, result)
      }
    }
    return results
  }

  private spool(event: ForceCodeEvent, failure: SinkDeliveryResult): void {
    if (!this.spoolFile) return
    mkdirSync(join(this.spoolFile, ".."), { recursive: true })
    appendFileSync(this.spoolFile, JSON.stringify({ event, failure, queuedAt: new Date().toISOString() }) + "\n")
  }

  /** Replay spooled events. Returns number of successfully redelivered events. */
  async flushSpool(): Promise<number> {
    if (!this.spoolFile || !existsSync(this.spoolFile)) return 0
    const lines = readFileSync(this.spoolFile, "utf-8").split("\n").filter(Boolean)
    let deliveredCount = 0
    const remaining: string[] = []
    for (const line of lines) {
      try {
        const record = JSON.parse(line) as { event: ForceCodeEvent }
        const results = await Promise.all(this.options.sinks.map((s) => s.deliver(record.event)))
        if (results.some((r) => r.delivered)) deliveredCount++
        else remaining.push(line)
      } catch {
        remaining.push(line)
      }
    }
    if (remaining.length === 0) {
      rmSync(this.spoolFile, { force: true })
    } else {
      writeFileSync(this.spoolFile, remaining.join("\n") + "\n")
    }
    return deliveredCount
  }

  get spooledCount(): number {
    if (!this.spoolFile || !existsSync(this.spoolFile)) return 0
    return readFileSync(this.spoolFile, "utf-8").split("\n").filter(Boolean).length
  }
}
