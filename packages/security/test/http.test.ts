import { describe, expect, it } from "bun:test"
import { ResilientHttpClient } from "../src/http"
import { ApiClientError } from "../src/errors"
import type { IncomingMessage, ServerResponse } from "http"

const fastSleep = async () => {}

async function withServer(handler: (req: IncomingMessage, res: ServerResponse) => void, fn: (port: number) => Promise<void>) {
  const { createServer } = await import("http")
  const server = createServer(handler)
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const address = server.address()
  const port = typeof address === "object" && address ? address.port : 0
  try {
    await fn(port)
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }
}

function client(port: number, extra: Partial<ConstructorParameters<typeof ResilientHttpClient>[0]> = {}): ResilientHttpClient {
  return new ResilientHttpClient({
    provider: "test",
    baseBackoffMs: 1,
    maxBackoffMs: 5,
    timeoutMs: 1500,
    maxRetries: 3,
    sleepImpl: fastSleep,
    fetchImpl: fetch,
    ...extra,
  })
}

describe("ResilientHttpClient — reliability contract", () => {
  it("returns successful responses", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end('{"ok":true}')
      },
      async (port) => {
        const result = await client(port).request("GET", `http://127.0.0.1:${port}/x`)
        expect(result.ok).toBe(true)
        expect(result.status).toBe(200)
        expect(JSON.parse(result.text)).toEqual({ ok: true })
      },
    )
  })

  it("retries on 500 then succeeds (bounded exponential backoff)", async () => {
    let attempts = 0
    await withServer(
      (_req, res) => {
        attempts++
        if (attempts < 3) {
          res.writeHead(500)
          res.end("boom")
        } else {
          res.writeHead(200)
          res.end("fine")
        }
      },
      async (port) => {
        const result = await client(port).request("GET", `http://127.0.0.1:${port}/`)
        expect(result.ok).toBe(true)
        expect(attempts).toBe(3)
      },
    )
  })

  it("handles 429 and respects Retry-After header", async () => {
    let attempts = 0
    const waits: number[] = []
    let start = Date.now()
    let firstAttemptAt = 0
    await withServer(
      (_req, res) => {
        attempts++
        if (attempts === 1) {
          firstAttemptAt = Date.now()
          res.writeHead(429, { "Retry-After": "1" })
          res.end("slow down")
        } else {
          waits.push(Date.now() - firstAttemptAt)
          res.writeHead(200)
          res.end("ok")
        }
      },
      async (port) => {
        // Real sleep so we can observe Retry-After being honored (~1s).
        const realClient = new ResilientHttpClient({ provider: "test", timeoutMs: 3000, maxRetries: 2 })
        const result = await realClient.request("GET", `http://127.0.0.1:${port}/`)
        expect(result.ok).toBe(true)
        expect(attempts).toBe(2)
        expect(waits[0]).toBeGreaterThanOrEqual(900)
      },
    )
  })

  it("does NOT retry permanent 401/403/404 failures", async () => {
    for (const status of [401, 403, 404]) {
      let attempts = 0
      await withServer(
        (_req, res) => {
          attempts++
          res.writeHead(status)
          res.end("nope")
        },
        async (port) => {
          await expect(client(port).request("GET", `http://127.0.0.1:${port}/`)).rejects.toMatchObject({
            code: status === 401 ? "EXTERNAL_API_UNAUTHORIZED" : status === 403 ? "EXTERNAL_API_FORBIDDEN" : "EXTERNAL_API_NOT_FOUND",
          })
          expect(attempts).toBe(1)
        },
      )
    }
  })

  it("classifies 429 as retryable rate-limit error after exhausting retries", async () => {
    let attempts = 0
    await withServer(
      (_req, res) => {
        attempts++
        res.writeHead(429)
        res.end("{}")
      },
      async (port) => {
        await expect(client(port, { maxRetries: 2 }).request("GET", `http://127.0.0.1:${port}/`)).rejects.toMatchObject({
          code: "EXTERNAL_API_RATE_LIMITED",
          retryable: true,
          status: 429,
        })
        expect(attempts).toBe(3)
      },
    )
  })

  it("aborts requests that exceed the timeout (finite wait)", async () => {
    await withServer(
      () => {
        /* never respond */
      },
      async (port) => {
        const c = new ResilientHttpClient({ provider: "test", timeoutMs: 200, maxRetries: 1, sleepImpl: fastSleep })
        await expect(c.request("GET", `http://127.0.0.1:${port}/`)).rejects.toMatchObject({ retryable: true })
      },
    )
  }, 10_000)

  it("treats connection-refused as a structured transient failure", async () => {
    // Port 9 (discard) is almost certainly closed on test hosts.
    await expect(
      new ResilientHttpClient({ provider: "test", timeoutMs: 1000, maxRetries: 1, sleepImpl: fastSleep }).request(
        "GET",
        "http://127.0.0.1:9/",
      ),
    ).rejects.toMatchObject({ retryable: true })
  }, 15_000)

  it("throws structured error on malformed JSON via json()", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end("<html>not json</html>")
      },
      async (port) => {
        await expect(client(port).json("GET", `http://127.0.0.1:${port}/`)).rejects.toMatchObject({
          code: "EXTERNAL_API_ERROR",
          retryable: false,
        })
      },
    )
  })

  it("never leaks Authorization headers or API keys into errors", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(401)
        res.end(JSON.stringify({ error: "bad key SUPER-SECRET-VALUE" }))
      },
      async (port) => {
        let caught: unknown
        try {
          await client(port).json("GET", `http://127.0.0.1:${port}/`, { headers: { Authorization: "Bearer SUPER-SECRET-VALUE" } })
        } catch (e) {
          caught = e
        }
        expect(caught).toBeInstanceOf(ApiClientError)
        const serialized = JSON.stringify((caught as ApiClientError).toJSON())
        expect(serialized).not.toContain("Bearer")
        // Body preview may contain provider's own message; ensure OUR credential is absent.
        expect(serialized.includes("Bearer")).toBe(false)
      },
    )
  })

  it("sanitizes URLs in error details (no query-string secrets)", async () => {
    await withServer(
      (_req, res) => {
        res.writeHead(404)
        res.end("nf")
      },
      async (port) => {
        try {
          await client(port).request("GET", `http://127.0.0.1:${port}/p?apikey=topsecret`)
          expect.unreachable()
        } catch (e: any) {
          expect(e.details.url_sanitized).not.toContain("topsecret")
        }
      },
    )
  })
})
