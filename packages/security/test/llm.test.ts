import { describe, expect, it } from "bun:test"
import { LlmRouter, classifyEndpoint, redactSensitive } from "../src/llm"
import { PolicyDeniedError } from "../src/errors"

describe("LLM router — deployment modes (negative-first)", () => {
  const external = { provider: "openai", endpoint: "https://api.openai.com/v1/chat/completions" }
  const local = { provider: "ollama", endpoint: "http://127.0.0.1:11434/api/chat" }

  it("CLOUD allows both local and external", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "CLOUD" }, dataPolicy: "ALLOW_EXTERNAL_AI" })
    expect(router.guard(external).allowed).toBe(true)
    expect(router.guard(local).allowed).toBe(true)
  })

  it("AIR_GAPPED denies ALL AI traffic", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "AIR_GAPPED" }, dataPolicy: "ALLOW_EXTERNAL_AI" })
    expect(() => router.guard(local)).toThrow(PolicyDeniedError)
    expect(() => router.guard(external)).toThrow(PolicyDeniedError)
  })

  it("OFFLINE denies external providers but allows local", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "OFFLINE" }, dataPolicy: "ALLOW_EXTERNAL_AI" })
    expect(() => router.guard(external)).toThrow(/OFFLINE mode forbids external/)
    expect(router.guard(local).allowed).toBe(true)
  })

  it("ON_PREM denies public endpoints but allows internal ones", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "ON_PREM" }, dataPolicy: "ALLOW_EXTERNAL_AI" })
    expect(() => router.guard({ provider: "azure", endpoint: "https://corp.openai.azure.com/openai/deployments/x/chat" })).toThrow(
      /ON_PREM/,
    )
    expect(router.guard({ provider: "vllm", endpoint: "http://10.0.4.15:8000/v1/completions" }).allowed).toBe(true)
  })

  it("blocked provider errors never include prompt payload", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "OFFLINE" }, dataPolicy: "ALLOW_EXTERNAL_AI" })
    try {
      router.guard({ ...external, caseId: "case-1", userId: "analyst@corp" })
      expect.unreachable()
    } catch (e: any) {
      const text = JSON.stringify(e.toJSON())
      expect(text).not.toMatch(/prompt|evidence|secret/i)
      expect(e.details.endpoint_class).toBe("external")
    }
  })
})

describe("LLM router — data policies", () => {
  const external = { provider: "anthropic", endpoint: "https://api.anthropic.com/v1/messages" }

  it("DENY_EXTERNAL_AI blocks external providers even in CLOUD deployments", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "CLOUD" }, dataPolicy: "DENY_EXTERNAL_AI" })
    expect(() => router.guard(external)).toThrow(/DENY_EXTERNAL_AI/)
  })

  it("LOCAL_ONLY behaves the same for external targets", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "CLOUD" }, dataPolicy: "LOCAL_ONLY" })
    expect(() => router.guard(external)).toThrow(/LOCAL_ONLY/)
  })

  it("REDACT_BEFORE_EXTERNAL_AI allows with redactionRequired=true", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "CLOUD" }, dataPolicy: "REDACT_BEFORE_EXTERNAL_AI" })
    const decision = router.guard(external)
    expect(decision.allowed).toBe(true)
    expect(decision.redactionRequired).toBe(true)
  })

  it("ALLOW_EXTERNAL_AI does not require redaction", () => {
    const router = new LlmRouter({ env: { FORCECODE_DEPLOYMENT_MODE: "CLOUD" }, dataPolicy: "ALLOW_EXTERNAL_AI" })
    expect(router.guard(external).redactionRequired).toBe(false)
  })
})

describe("Endpoint classification", () => {
  it("knows cloud hosts", () => {
    for (const url of [
      "https://api.openai.com/v1/x",
      "https://api.anthropic.com",
      "https://openrouter.ai/api",
      "https://foo.aws-api.amazonaws.com",
      "https://random-public-host.com",
    ]) {
      expect(classifyEndpoint(url)).toBe("external")
    }
  })

  it("knows internal hosts", () => {
    for (const url of [
      "http://localhost:8080",
      "http://127.0.0.1:11434",
      "http://10.1.2.3:8000",
      "http://192.168.1.50:1234",
      "http://172.16.9.9",
      "http://llm.corp.internal",
    ]) {
      expect(classifyEndpoint(url)).toBe("internal")
    }
  })

  it("treats unparseable endpoints as external (fail closed)", () => {
    expect(classifyEndpoint("not a url")).toBe("external")
  })
})

describe("DLP redaction", () => {
  it("redacts common credential formats", () => {
    const input = [
      "aws key AKIAIOSFODNN7EXAMPLE found",
      "openai key sk-abcdefghijklmnop123456",
      "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
      "Authorization: Bearer abcdefghijklmnopqrstuvwx",
      "slack xoxb-123456789012-abcdef",
      "github ghp_abcdefghijklmnopqrstuvwxyz012345",
      "password=hunter22secret",
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEpA\n-----END RSA PRIVATE KEY-----",
    ].join("\n")

    const result = redactSensitive(input)
    expect(result.text).toContain("[REDACTED:")
    expect(result.text).not.toContain("AKIAIOSFODNN7EXAMPLE")
    expect(result.text).not.toContain("sk-abcdefghijklmnop123456")
    expect(result.text).not.toContain("eyJhbGciOiJIUzI1NiJ9")
    expect(result.text).not.toContain("Bearer abcdefghijklmnopqrstuvwx")
    expect(result.text).not.toContain("xoxb-123456789012-abcdef")
    expect(result.text).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz012345")
    expect(result.text).not.toContain("hunter22secret")
    expect(result.text).not.toContain("PRIVATE KEY")
    expect(Object.keys(result.matches).length).toBeGreaterThanOrEqual(6)
  })

  it("optionally redacts emails and IPs for PII-sensitive exports", () => {
    const input = "Contact bob.smith@acme-corp.com from 203.0.113.7"
    const full = redactSensitive(input, { emails: true, ipv4: true })
    expect(full.text).not.toContain("bob.smith@acme-corp.com")
    expect(full.text).not.toContain("203.0.113.7")
    // Default keeps emails/IPs (they are often the evidence itself).
    const minimal = redactSensitive(input)
    expect(minimal.text).toContain("bob.smith@acme-corp.com")
  })
})
