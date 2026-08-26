import { describe, expect, it } from "bun:test"
import { ExecutionPolicy, FORBIDDEN_HOST_BINARIES, OperationClass } from "../src/policy"
import { DirectHostExecutionError, PolicyDeniedError } from "../src/errors"

const NO_ENV = { FORCECODE_HOST_SHELL: undefined as string | undefined }

describe("ExecutionPolicy — host shell lockdown (negative-first)", () => {
  it("DENIES direct host shell execution by default", () => {
    const policy = new ExecutionPolicy({ env: {} })
    expect(() => policy.assertHostShellAllowed("bash -c 'curl evil'")).toThrow(DirectHostExecutionError)
  })

  it("DENIES even with admin flag unless BOTH keys are present", () => {
    const policy = new ExecutionPolicy({ env: {}, allowHostShell: true })
    expect(() => policy.assertHostShellAllowed("cmd /c whoami")).toThrow(/prohibited/)
    expect(policy.hostShellAllowed()).toBe(false)
  })

  it("allows ONLY with explicit two-key administrative override", () => {
    const policy = new ExecutionPolicy({ env: { FORCECODE_HOST_SHELL: "allow" }, allowHostShell: true })
    expect(policy.hostShellAllowed()).toBe(true)
    expect(() => policy.assertHostShellAllowed("ls")).not.toThrow()
  })

  it("an agent cannot enable the override via env alone", () => {
    const policy = new ExecutionPolicy({ env: { FORCECODE_HOST_SHELL: "allow" }, allowHostShell: false })
    expect(policy.hostShellAllowed()).toBe(false)
    expect(() => policy.assertHostShellAllowed("bash")).toThrow()
  })

  it("error carries remediation guidance pointing at SandboxExecutor", () => {
    const policy = new ExecutionPolicy({ env: NO_ENV })
    try {
      policy.assertHostShellAllowed("powershell -enc AAAA")
      expect.unreachable()
    } catch (e: any) {
      expect(e.code).toBe("DIRECT_HOST_EXECUTION_PROHIBITED")
      expect(JSON.stringify(e.details)).toMatch(/SandboxExecutor/)
    }
  })
})

describe("ExecutionPolicy — approved binary allowlist", () => {
  const policy = new ExecutionPolicy({ env: {} })

  it("allows vetted forensic binaries", () => {
    for (const bin of ["file", "strings", "tshark", "vol3", "mmls", "yara", "binwalk", "docker"]) {
      expect(() => policy.assertHostBinaryApproved(bin)).not.toThrow()
    }
  })

  it("rejects shells and interpreters even if someone adds them to the allowlist", () => {
    for (const bin of ["sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "python", "python3", "node", "perl"]) {
      expect(() => policy.assertHostBinaryApproved(bin)).toThrow(DirectHostExecutionError)
    }
  })

  it("rejects binaries by absolute path containing interpreter names", () => {
    expect(() => policy.assertHostBinaryApproved("/usr/bin/bash")).toThrow(DirectHostExecutionError)
    expect(() => policy.assertHostBinaryApproved("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")).toThrow(
      DirectHostExecutionError,
    )
  })

  it("denies unknown non-forensic binaries (fail closed)", () => {
    expect(() => policy.assertHostBinaryApproved("nc")).toThrow(PolicyDeniedError)
    expect(() => policy.assertHostBinaryApproved("curl")).toThrow(PolicyDeniedError)
    expect(() => policy.assertHostBinaryApproved("wget")).toThrow(PolicyDeniedError)
    expect(() => policy.assertHostBinaryApproved("gcc")).toThrow(PolicyDeniedError)
  })

  it("forbidden list covers the documented interpreters", () => {
    for (const required of ["bash", "sh", "powershell", "pwsh", "python", "python3", "node"]) {
      expect(FORBIDDEN_HOST_BINARIES.has(required)).toBe(true)
    }
  })
})

describe("ExecutionPolicy — operation matrix & sandbox", () => {
  it("sandbox execution is allowed according to policy in normal modes", () => {
    const policy = new ExecutionPolicy({ env: { FORCECODE_DEPLOYMENT_MODE: "CLOUD" } })
    expect(() => policy.assertSandboxExecutionAllowed("sandbox_execute")).not.toThrow()
  })

  it("sandbox execution is DENIED in AIR_GAPPED mode", () => {
    const policy = new ExecutionPolicy({ env: { FORCECODE_DEPLOYMENT_MODE: "AIR_GAPPED" } })
    expect(() => policy.assertSandboxExecutionAllowed("sandbox_execute")).toThrow(PolicyDeniedError)
  })

  it("unknown operation classes fail closed", () => {
    const policy = new ExecutionPolicy({ env: {} })
    expect(() =>
      policy.assertAllowed({ operationClass: "totally_new_op" as OperationClass, tool: "rogue" }),
    ).toThrow(/unknown operation class/)
  })

  it("privileged operations are denied by default", () => {
    const policy = new ExecutionPolicy({ env: {} })
    expect(policy.authorize({ operationClass: OperationClass.PRIVILEGED, tool: "x" }).decision).toBe("deny")
  })

  it("deployment mode defaults to CLOUD and validates input", () => {
    expect(new ExecutionPolicy({ env: {} }).authorize({ operationClass: OperationClass.EVIDENCE_READ, tool: "t" }).decision).toBe("allow")
    const { getDeploymentMode } = require("../src/policy") as typeof import("../src/policy")
    expect(getDeploymentMode({})).toBe("CLOUD")
    expect(getDeploymentMode({ FORCECODE_DEPLOYMENT_MODE: "on_prem" })).toBe("ON_PREM")
    expect(getDeploymentMode({ FORCECODE_DEPLOYMENT_MODE: "bogus" })).toBe("CLOUD")
  })
})
