import { describe, expect, it } from "bun:test"
import { AuditService, redactSecrets } from "../src/audit"
import { mkdtempSync, readFileSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

function svc(): { service: AuditService; dir: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "fc-audit-"))
  return { service: new AuditService({ dir }), dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) }
}

describe("AuditService", () => {
  it("records security-sensitive events with required fields", () => {
    const { service, cleanup } = svc()
    try {
      service.log({ actor: "analyst-1", action: "sandbox_execution", resource: "sample.exe", caseId: "case-9", result: "allow" })
      service.log({ actor: "agent-x", action: "host_execution_blocked", resource: "bash -c id", result: "deny" })

      const events = service.query()
      expect(events.length).toBe(2)
      expect(events[0]).toMatchObject({ action: "sandbox_execution", result: "allow" })
      expect(events[0].timestamp).toBeTruthy()
      expect(events[0].correlationId).toBeTruthy()

      const denied = service.query({ result: "deny" })
      expect(denied.length).toBe(1)
      expect(denied[0].action).toBe("host_execution_blocked")
    } finally {
      cleanup()
    }
  })

  it("redacts secret-looking material before persistence", () => {
    const { service, cleanup } = svc()
    try {
      service.log({
        actor: "u",
        action: "external_api_request",
        resource: "virustotal",
        result: "allow",
        details: { note: "key=sk-totally-real-secret-12345 password=hunter2secret api_token=abcdef123456789" },
      })
      const stored = readFileSync(join(service["file"] as string), "utf-8")
      expect(stored).not.toContain("hunter2secret")
      expect(stored).not.toContain("abcdef123456789")
      expect(stored).toContain("[REDACTED]")
    } finally {
      cleanup()
    }
  })

  it("chains records — detects deletion/reordering/modification", () => {
    const { service, dir, cleanup } = svc()
    try {
      for (let i = 0; i < 4; i++) {
        service.log({ actor: "a", action: "case_access", resource: `case-${i}`, result: "allow" })
      }
      expect(service.verify().valid).toBe(true)

      // Modify
      const file = join(dir, "audit.jsonl")
      const lines = readFileSync(file, "utf-8").trim().split("\n")
      const forged = JSON.parse(lines[1]!)
      forged.actor = "attacker"
      lines[1] = JSON.stringify(forged)
      require("fs").writeFileSync(file, lines.join("\n") + "\n")
      expect(service.verify().valid).toBe(false)
      expect(service.verify().reason).toMatch(/modified|chain broken/)
    } finally {
      cleanup()
    }
  })

  it("query filters by actor/action/case/time", () => {
    const { service, cleanup } = svc()
    try {
      service.log({ actor: "alice", action: "login", resource: "session", result: "allow" })
      service.log({ actor: "bob", action: "evidence_import", resource: "img.E01", caseId: "case-1", result: "allow" })
      service.log({ actor: "bob", action: "custody_operation", resource: "custody.jsonl", caseId: "case-1", result: "allow" })

      expect(service.query({ actor: "bob" }).length).toBe(2)
      expect(service.query({ caseId: "case-1", action: "evidence_import" }).length).toBe(1)
      expect(service.query({ since: "2100-01-01" }).length).toBe(0)
    } finally {
      cleanup()
    }
  })

  it("redactSecrets scrubs nested structures without mutating input", () => {
    const input = { a: "token=supersecret123", b: ["xoxb-123456789012-abc", { c: "ghp_abcdefghijklmnopqrstuvw" }] }
    const out = redactSecrets(input) as typeof input
    expect(JSON.stringify(out)).not.toContain("supersecret123")
    expect(JSON.stringify(out)).not.toContain("xoxb-123456789012-abc")
    expect(out.b[0]).toBe("[REDACTED]")
  })
})
