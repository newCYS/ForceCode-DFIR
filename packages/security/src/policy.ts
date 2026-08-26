/**
 * ForceCode DFIR — centralized ExecutionPolicy.
 *
 * SECURITY BOUNDARY: this module is the single authority that decides whether
 * an operation may touch the host operating system, the sandbox runtime, the
 * network, or external AI providers. It is enforced in executable code — NOT
 * in prompts, agent instructions or UI dialogs.
 *
 * Design rules (see docs/SANDBOX-MODEL.md):
 *  - Fail closed: unknown operations are denied.
 *  - HOST_SHELL_EXECUTION is DENY by default and can only be enabled by an
 *    explicit administrative environment override (FORCECODE_HOST_SHELL=allow)
 *    combined with a policy config flag. An autonomous agent can never flip it.
 *  - Untrusted artifact execution is only permitted through SANDBOX_EXECUTION.
 */

import { DirectHostExecutionError, PolicyDeniedError } from "./errors"

export enum OperationClass {
  EVIDENCE_READ = "evidence_read",
  EVIDENCE_PARSE = "evidence_parse",
  METADATA_EXTRACTION = "metadata_extraction",
  FILE_ANALYSIS = "file_analysis",
  NETWORK_INTEL = "network_intel",
  EXTERNAL_API = "external_api",
  SANDBOX_EXECUTION = "sandbox_execution",
  HOST_TOOL_EXECUTION = "host_tool_execution",
  HOST_SHELL_EXECUTION = "host_shell_execution",
  PRIVILEGED = "privileged",
}

export type Decision = "allow" | "deny"

export type DeploymentMode = "CLOUD" | "ON_PREM" | "OFFLINE" | "AIR_GAPPED"

export interface OperationRequest {
  operationClass: OperationClass
  /** Tool or subsystem requesting the operation, e.g. "tshark". */
  tool: string
  /** Free-form context (paths, provider names). Never include secret material. */
  detail?: string
}

export interface PolicyDecision {
  decision: Decision
  reason: string
}

/**
 * Binaries approved for direct host execution by DFIR tools. These are read-only
 * forensic parsers/analyzers invoked with argv arrays (never shell strings) by
 * vetted tools. ANY other binary — including shells and interpreters — is
 * rejected at the shared execution layer. Untrusted samples never appear here;
 * they must go through SandboxExecutor.
 */
export const APPROVED_HOST_BINARIES: ReadonlySet<string> = new Set([
  // identification / metadata / extraction
  "file",
  "strings",
  "exiftool",
  "sha256sum",
  "sha1sum",
  "md5sum",
  "find",
  // signature / malware analysis
  "yara",
  "yarac",
  "binwalk",
  // memory forensics
  "vol",
  "vol.py",
  "vol3",
  "volatility3",
  // disk forensics (sleuthkit)
  "mmls",
  "fls",
  "fsstat",
  "icat",
  "blkls",
  "img_stat",
  "istat",
  // carving
  "foremost",
  "scalpel",
  "photorec",
  // network forensics
  "tshark",
  "tcpflow",
  // reverse engineering (analysis modes only)
  "analyzeHeadless",
  "r2",
  "radare2",
  "apktool",
  "androguard",
  // sandbox runtime control plane (docker CLI itself, not container payloads)
  "docker",
])

/** Shells/interpreters that must NEVER be spawned through any execution path. */
export const FORBIDDEN_HOST_BINARIES: ReadonlySet<string> = new Set([
  "sh",
  "bash",
  "dash",
  "zsh",
  "fish",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "python",
  "python3",
  "perl",
  "ruby",
  "node",
  "node.exe",
  "bun",
  "bun.exe",
  "osascript",
  "open",
  "xdg-open",
  "start",
])

const EXECUTION_POLICY_MATRIX: Record<OperationClass, { host: Decision; sandbox: Decision; defaultDecision: Decision }> =
  {
    [OperationClass.EVIDENCE_READ]: { host: "allow", sandbox: "allow", defaultDecision: "allow" },
    [OperationClass.EVIDENCE_PARSE]: { host: "allow", sandbox: "allow", defaultDecision: "allow" },
    [OperationClass.METADATA_EXTRACTION]: { host: "allow", sandbox: "allow", defaultDecision: "allow" },
    [OperationClass.FILE_ANALYSIS]: { host: "allow", sandbox: "allow", defaultDecision: "allow" },
    [OperationClass.NETWORK_INTEL]: { host: "deny", sandbox: "allow", defaultDecision: "allow" },
    [OperationClass.EXTERNAL_API]: { host: "deny", sandbox: "deny", defaultDecision: "allow" },
    [OperationClass.SANDBOX_EXECUTION]: { host: "deny", sandbox: "allow", defaultDecision: "allow" },
    [OperationClass.HOST_TOOL_EXECUTION]: { host: "allow", sandbox: "deny", defaultDecision: "allow" },
    [OperationClass.HOST_SHELL_EXECUTION]: { host: "deny", sandbox: "deny", defaultDecision: "deny" },
    [OperationClass.PRIVILEGED]: { host: "deny", sandbox: "deny", defaultDecision: "deny" },
  }

export function getDeploymentMode(env: Record<string, string | undefined> = process.env): DeploymentMode {
  const raw = (env.FORCECODE_DEPLOYMENT_MODE || "").toUpperCase()
  if (raw === "CLOUD" || raw === "ON_PREM" || raw === "OFFLINE" || raw === "AIR_GAPPED") return raw
  return "CLOUD"
}

export interface ExecutionPolicyOptions {
  env?: Record<string, string | undefined>
  /**
   * Administrative kill switch for HOST_SHELL_EXECUTION. Defaults to false.
   * Even when true, callers must ALSO set FORCECODE_HOST_SHELL=allow in the
   * environment; this two-key design prevents an accidental config value from
   * re-enabling host shells. The autonomous agent has no path to set either.
   */
  allowHostShell?: boolean
}

export class ExecutionPolicy {
  private readonly env: Record<string, string | undefined>
  private readonly allowHostShellFlag: boolean

  constructor(options: ExecutionPolicyOptions = {}) {
    this.env = options.env ?? process.env
    this.allowHostShellFlag = options.allowHostShell ?? false
  }

  authorize(request: OperationRequest): PolicyDecision {
    const entry = EXECUTION_POLICY_MATRIX[request.operationClass]
    if (!entry) {
      return { decision: "deny", reason: `unknown operation class '${request.operationClass}'` }
    }
    return { decision: entry.defaultDecision, reason: `policy matrix entry for ${request.operationClass}` }
  }

  assertAllowed(request: OperationRequest): void {
    const decision = this.authorize(request)
    if (decision.decision === "deny") {
      throw new PolicyDeniedError(request.operationClass, decision.reason, { tool: request.tool })
    }
  }

  /**
   * Hard gate for host shell execution. Throws DirectHostExecutionError unless
   * BOTH the admin flag AND the environment override are present. This gate is
   * called from the lowest shared execution layer so every caller inherits it.
   */
  assertHostShellAllowed(commandDescription: string): void {
    if (this.hostShellAllowed()) return
    throw new DirectHostExecutionError(commandDescription)
  }

  hostShellAllowed(): boolean {
    return this.allowHostShellFlag && this.env.FORCECODE_HOST_SHELL === "allow"
  }

  /**
   * Validates that a binary may be spawned directly on the host by a DFIR tool.
   * Enforces the approved-binary allowlist and the forbidden-interpreter denylist.
   * `file` here is the exact argv[0] the executor will spawn — no shell involved.
   */
  assertHostBinaryApproved(file: string): void {
    const normalized = file.includes("/") || file.includes("\\") ? basenameLike(file) : file
    const lower = normalized.toLowerCase()
    if (FORBIDDEN_HOST_BINARIES.has(lower) || FORBIDDEN_HOST_BINARIES.has(lower.replace(/\.exe$/, ""))) {
      throw new DirectHostExecutionError(`${file} (forbidden interpreter/shell)`)
    }
    if (!APPROVED_HOST_BINARIES.has(normalized) && !APPROVED_HOST_BINARIES.has(lower)) {
      throw new PolicyDeniedError(OperationClass.HOST_TOOL_EXECUTION, `binary '${normalized}' is not on the approved forensic tool allowlist`, {
        binary: normalized,
      })
    }
  }

  /**
   * Sandbox execution is allowed according to policy: permitted by default,
   * but blocked entirely in AIR_GAPPED deployments where even local container
   * runtimes are considered out of scope for evidence handling.
   */
  assertSandboxExecutionAllowed(tool: string): void {
    if (getDeploymentMode(this.env) === "AIR_GAPPED") {
      throw new PolicyDeniedError(OperationClass.SANDBOX_EXECUTION, "sandbox execution is disabled in AIR_GAPPED deployment mode", {
        tool,
      })
    }
  }
}

function basenameLike(file: string): string {
  const idx = Math.max(file.lastIndexOf("/"), file.lastIndexOf("\\"))
  return idx >= 0 ? file.slice(idx + 1) : file
}

/** Shared singleton used by library code paths. Tests construct their own. */
export const executionPolicy = new ExecutionPolicy()
