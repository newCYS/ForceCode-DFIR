import { describe, expect, it } from "bun:test"
import { EventBus, SplunkHecSink, TheHiveSink, WebhookSink } from "../src/integrations"
import { createHmac } from "crypto"
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"
import type { IncomingMessage, ServerResponse } from "http"

const EVENT = {
  type: "malware_detected" as const,
  timestamp: new Date().toISOString(),
  severity: "critical" as const,
  caseId: "case-77",
  actor: "analyst-1",
  summary: "Emotet loader detected in sample.exe",
  details: { sha256: "ab".repeat(32), detections: 42 },
}

async function withCapture(handler: (body: string, req: IncomingMessage, res: ServerResponse) => void) {
  const bodies: string[] = []
  const headers: Record<string, string | undefined> = {}
  const { createServer } = await import("http")
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let data = ""
    req.on("data", (chunk) => (data += chunk))
    req.on("end", () => {
      bodies.push(data)
      Object.assign(headers, Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? v[0] : v])))
      handler(data, req, res)
    })
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const address = server.address()
  const port = typeof address === "object" && address ? address.port : 0
  return {
    port,
    bodies,
    headers,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  }
}

describe("SIEM integration — webhook", () => {
  it("delivers signed structured JSON events", async () => {
    process.env.FC_TEST_WEBHOOK_SECRET = "whsec-123456789"
    const server = await withCapture((_body, _req, res) => {
      res.writeHead(200)
      res.end("ok")
    })
    try {
      const sink = new WebhookSink({ url: `http://127.0.0.1:${server.port}/hook`, signingSecretEnv: "FC_TEST_WEBHOOK_SECRET" })
      const result = await sink.deliver(EVENT)
      expect(result.delivered).toBe(true)

      const sent = JSON.parse(server.bodies[0]!)
      expect(sent.source).toBe("forcecode-dfir")
      expect(sent.type).toBe("malware_detected")
      expect(sent.caseId).toBe("case-77")

      // HMAC signature is present and verifiable.
      const sig = server.headers["x-forcecode-signature"]
      expect(sig).toMatch(/^sha256=[a-f0-9]{64}$/)
      const expected = createHmac("sha256", "whsec-123456789").update(server.bodies[0]!).digest("hex")
      expect(sig).toBe(`sha256=${expected}`)
    } finally {
      delete process.env.FC_TEST_WEBHOOK_SECRET
      await server.close()
    }
  })

  it("fails safely when the signing secret env var is missing", async () => {
    delete process.env.FC_TEST_MISSING_SECRET
    const sink = new WebhookSink({
      url: "http://127.0.0.1:1/hook",
      signingSecretEnv: "FC_TEST_MISSING_SECRET",
      fetchImpl: (async () => {
        throw new Error("should not be called")
      }) as unknown as typeof fetch,
    })
    const result = await sink.deliver(EVENT)
    expect(result.delivered).toBe(false)
    expect(result.error).toMatch(/signing secret/)
  })

  it("reports failed delivery with provider status", async () => {
    const server = await withCapture((_b, _req, res) => {
      res.writeHead(503)
      res.end("unavailable")
    })
    try {
      const sink = new WebhookSink({ url: `http://127.0.0.1:${server.port}/hook`, timeoutMs: 2000 })
      const result = await sink.deliver(EVENT)
      expect(result.delivered).toBe(false)
      expect(result.status).toBe(503)
    } finally {
      await server.close()
    }
  }, 15_000)
})

describe("SIEM integration — Splunk HEC", () => {
  it("sends HEC-formatted payloads with the Splunk token scheme", async () => {
    process.env.FC_TEST_SPLUNK_TOKEN = "hec-token-value"
    const server = await withCapture((_b, req, res) => {
      if (req.url === "/services/collector/event") {
        res.writeHead(200)
        res.end('{"text":"Success","code":0}')
      } else {
        res.writeHead(404)
        res.end()
      }
    })
    try {
      const sink = new SplunkHecSink({ hecUrl: `http://127.0.0.1:${server.port}`, tokenEnv: "FC_TEST_SPLUNK_TOKEN" })
      const result = await sink.deliver(EVENT)
      expect(result.delivered).toBe(true)
      const payload = JSON.parse(server.bodies[0]!)
      expect(payload.sourcetype).toBe("forcecode:event")
      expect(payload.event.sha256 ?? payload.event.details?.sha256).toBeTruthy()
      expect(server.headers.authorization).toBe("Splunk hec-token-value")
    } finally {
      delete process.env.FC_TEST_SPLUNK_TOKEN
      await server.close()
    }
  })

  it("fails closed without a configured token", async () => {
    delete process.env.FC_TEST_NO_TOKEN
    const sink = new SplunkHecSink({
      hecUrl: "http://127.0.0.1:8088",
      tokenEnv: "FC_TEST_NO_TOKEN",
      fetchImpl: (async () => {
        throw new Error("must not be called")
      }) as unknown as typeof fetch,
    })
    const result = await sink.deliver(EVENT)
    expect(result.delivered).toBe(false)
    expect(result.error).toMatch(/token env/)
  })
})

describe("SIEM integration — TheHive", () => {
  it("creates alerts with mapped severities", async () => {
    process.env.FC_TEST_HIVE_KEY = "hive-key"
    const server = await withCapture((_b, req, res) => {
      if (req.url === "/api/v1/alert") {
        res.writeHead(201)
        res.end('{"_id":"alert_1"}')
      } else {
        res.writeHead(404)
        res.end()
      }
    })
    try {
      const sink = new TheHiveSink({ baseUrl: `http://127.0.0.1:${server.port}`, apiKeyEnv: "FC_TEST_HIVE_KEY" })
      const result = await sink.deliver(EVENT)
      expect(result.delivered).toBe(true)
      const alert = JSON.parse(server.bodies[0]!)
      expect(alert.severity).toBe(4)
      expect(alert.tags).toContain("forcecode")
    } finally {
      delete process.env.FC_TEST_HIVE_KEY
      await server.close()
    }
  })
})

describe("EventBus — durable spool & retry", () => {
  it("spools failed deliveries and flushes them later", async () => {
    const spoolDir = mkdtempSync(join(tmpdir(), "fc-spool-"))
    let failFirst = true
    const server = await withCapture((_b, _req, res) => {
      if (failFirst) {
        res.writeHead(500)
        res.end("down")
      } else {
        res.writeHead(200)
        res.end("ok")
      }
    })
    try {
      const bus = new EventBus({
        sinks: [new WebhookSink({ url: `http://127.0.0.1:${server.port}/hook` })],
        spoolDir,
      })

      failFirst = true
      await bus.publish(EVENT)
      expect(bus.spooledCount).toBe(1)

      failFirst = false
      const redelivered = await bus.flushSpool()
      expect(redelivered).toBeGreaterThanOrEqual(1)
      expect(bus.spooledCount).toBe(0)
    } finally {
      rmSync(spoolDir, { recursive: true, force: true })
      await server.close()
    }
  }, 20_000)

  it("never throws even when all sinks are unreachable (analysis must not break)", async () => {
    const spoolDir = mkdtempSync(join(tmpdir(), "fc-spool2-"))
    try {
      const bus = new EventBus({
        sinks: [
          new WebhookSink({ url: "http://127.0.0.1:9/hook", timeoutMs: 300 }),
          new SplunkHecSink({ hecUrl: "http://127.0.0.1:9", tokenEnv: "DEFINITELY_UNSET_VAR_XYZ" }),
        ],
        spoolDir,
      })
      const results = await bus.publish(EVENT)
      expect(results.length).toBe(2)
      expect(results.every((r) => !r.delivered)).toBe(true)
      expect(bus.spooledCount).toBeGreaterThanOrEqual(1)
    } finally {
      rmSync(spoolDir, { recursive: true, force: true })
    }
  }, 20_000)
})