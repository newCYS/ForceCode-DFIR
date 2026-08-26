/**
 * ForceCode DFIR — ResilientHttpClient.
 *
 * Every external HTTP request MUST go through this client. Guarantees:
 *  - finite timeout on every request (AbortController)
 *  - bounded retries with exponential backoff + jitter
 *  - Retry-After respected (429/503 with the header, and 408/429/5xx generally)
 *  - NO retry on permanent failures (401/403/404 and other non-transient 4xx)
 *  - structured ApiClientError; Authorization headers are never echoed
 */

import { ApiClientError } from "./errors"

export interface HttpAttemptResult {
  status: number
  ok: boolean
  headers: Headers
  text: string
}

export interface ResilientHttpClientOptions {
  provider: string
  timeoutMs?: number
  maxRetries?: number
  baseBackoffMs?: number
  maxBackoffMs?: number
  fetchImpl?: typeof fetch
  sleepImpl?: (ms: number) => Promise<void>
  /** Extra default headers (e.g. API keys). Never logged or surfaced in errors. */
  headers?: Record<string, string>
}

const RETRYABLE_STATUS = new Set([408, 429, 500, 502, 503, 504])

export class ResilientHttpClient {
  private readonly timeoutMs: number
  private readonly maxRetries: number
  private readonly baseBackoffMs: number
  private readonly maxBackoffMs: number
  private readonly doFetch: typeof fetch
  private readonly sleep: (ms: number) => Promise<void>

  constructor(private readonly options: ResilientHttpClientOptions) {
    this.timeoutMs = options.timeoutMs ?? 30_000
    this.maxRetries = options.maxRetries ?? 3
    this.baseBackoffMs = options.baseBackoffMs ?? 500
    this.maxBackoffMs = options.maxBackoffMs ?? 30_000
    this.doFetch = options.fetchImpl ?? fetch
    this.sleep = options.sleepImpl ?? ((ms) => new Promise((r) => setTimeout(r, ms)))
  }

  async request(
    method: "GET" | "POST",
    url: string,
    init: { headers?: Record<string, string>; body?: string } = {},
  ): Promise<HttpAttemptResult> {
    const headers = { ...this.options.headers, ...init.headers }
    let lastError: ApiClientError | undefined

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      if (attempt > 0) {
        const wait = this.backoffMs(attempt, lastError?.status, lastError?.details?.["retryAfterMs"] as number | undefined)
        await this.sleep(wait)
      }

      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), this.timeoutMs)
      let result: HttpAttemptResult | undefined
      try {
        const response = await this.doFetch(url, {
          method,
          headers,
          body: init.body,
          signal: controller.signal,
        })
        const text = await response.text()
        result = { status: response.status, ok: response.ok, headers: response.headers, text }
      } catch (error: any) {
        if (error?.name === "AbortError" || controller.signal.aborted) {
          lastError = new ApiClientError({
            provider: this.options.provider,
            retryable: true,
            message: `request timed out after ${this.timeoutMs}ms`,
            details: { url_sanitized: sanitizeUrl(url), timeout_ms: this.timeoutMs },
          })
        } else {
          // Network-level failure (ECONNREFUSED, DNS, TLS...) — transient by default.
          lastError = new ApiClientError({
            provider: this.options.provider,
            retryable: true,
            message: `network failure: ${error?.cause?.code || error?.code || error?.name || "unknown"}`,
            details: { url_sanitized: sanitizeUrl(url) },
          })
        }
      } finally {
        clearTimeout(timer)
      }

      // HTTP-status handling lives OUTSIDE the catch above so structured
      // errors thrown here are never mistaken for network failures.
      if (result) {
        if (result.ok) return result
        const apiError = this.toApiError(url, result)
        lastError = apiError
        if (!this.shouldRetry(result.status)) throw apiError
      }
    }

    throw (
      lastError ??
      new ApiClientError({ provider: this.options.provider, retryable: true, message: "request failed", details: { url_sanitized: sanitizeUrl(url) } })
    )
  }

  async json<T>(method: "GET" | "POST", url: string, init: { headers?: Record<string, string>; body?: string } = {}): Promise<T> {
    const res = await this.request(method, url, init)
    try {
      return JSON.parse(res.text) as T
    } catch {
      throw new ApiClientError({
        provider: this.options.provider,
        status: res.status,
        retryable: false,
        message: `malformed JSON response from provider`,
        details: { url_sanitized: sanitizeUrl(url), body_preview: res.text.slice(0, 200) },
      })
    }
  }

  private shouldRetry(status: number): boolean {
    return RETRYABLE_STATUS.has(status)
  }

  private backoffMs(attempt: number, status?: number, retryAfterMs?: number): number {
    if (retryAfterMs && retryAfterMs > 0) return Math.min(retryAfterMs, this.maxBackoffMs)
    const exp = Math.min(this.baseBackoffMs * 2 ** (attempt - 1), this.maxBackoffMs)
    const jitter = Math.random() * exp * 0.25
    void status
    return Math.floor(exp + jitter)
  }

  /**
   * Convert an HTTP failure into a structured ApiClientError.
   */
  private toApiError(url: string, result: HttpAttemptResult): ApiClientError {
    const retryAfterHeader = result.headers.get("retry-after")
    const retryAfterMs = retryAfterHeader ? parseRetryAfter(retryAfterHeader) : undefined
    return new ApiClientError({
      provider: this.options.provider,
      status: result.status,
      retryable: this.shouldRetry(result.status),
      message:
        result.status === 429
          ? `rate limited by ${this.options.provider}`
          : result.status === 401 || result.status === 403
            ? `authentication/authorization rejected by ${this.options.provider} (check credentials)`
            : `${this.options.provider} returned HTTP ${result.status}`,
      requestId: result.headers.get("x-request-id") || undefined,
      details: {
        url_sanitized: sanitizeUrl(url),
        ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
        body_preview: result.text.slice(0, 200),
      },
    })
  }
}

/** ApiClientError that can also be thrown imperatively. */
export interface ThrowableApiError extends ApiClientError {
  throwable(): ApiClientError
}

function parseRetryAfter(header: string): number | undefined {
  const seconds = Number(header)
  if (Number.isFinite(seconds) && seconds >= 0) return seconds * 1000
  const date = Date.parse(header)
  if (!Number.isNaN(date)) return Math.max(0, date - Date.now())
  return undefined
}

/** Strip query strings and credentials from URLs before logging/errors. */
export function sanitizeUrl(url: string): string {
  try {
    const parsed = new URL(url)
    parsed.search = ""
    parsed.hash = ""
    parsed.username = ""
    parsed.password = ""
    return parsed.toString()
  } catch {
    return "<invalid-url>"
  }
}
