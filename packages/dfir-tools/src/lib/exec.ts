/**
 * ForceCode DFIR — centralized execution + custody library.
 *
 * SECURITY BOUNDARY: every external process spawn performed by a DFIR tool
 * MUST go through execFile()/runAndLog()/execWithCustody() in this module.
 * The shared layer enforces:
 *
 *   1. ExecutionPolicy gates (approved-binary allowlist; shells/interpreters
 *      are hard-rejected with DirectHostExecutionError).
 *   2. Finite timeouts and output caps on EVERY invocation (fail closed when
 *      a caller omits a timeout).
 *   3. Cryptographically keyed chain-of-custody logging (HMAC-SHA256, key
 *      rotation) via @forcecode/security's CustodyService.
 *
 * There is no sanctioned path from an agent/tool to a host shell here. See
 * docs/SANDBOX-MODEL.md for the execution policy matrix.
 */

import { execFileSync } from "child_process"
import { createHash } from "crypto"
import {
  CustodyService,
  DirectHostExecutionError,
  ExecutionPolicy,
  OperationClass,
  executionPolicy as sharedPolicy,
  resourceLimiter as sharedLimiter,
} from "@forcecode/security"

const capabilityCache = new Map<string, boolean>()

export function checkCapability(binary: string): boolean {
  if (capabilityCache.has(binary)) return capabilityCache.get(binary)!
  try {
    // Capability probes run fixed argv ("where"/"which" + name): no shell,
    // finite timeout, never attacker-controlled beyond the binary NAME which
    // is validated by the policy allowlist check below.
    sharedPolicy.assertHostBinaryApproved(binary)
    if (process.platform === "win32") {
      execFileSync("where", [binary], { encoding: "utf-8", stdio: "pipe", timeout: 5000 })
    } else {
      execFileSync("which", [binary], { encoding: "utf-8", stdio: "pipe", timeout: 5000 })
    }
    capabilityCache.set(binary, true)
    return true
  } catch {
    capabilityCache.set(binary, false)
    return false
  }
}

export function getCapabilityStatus(binary: string): string {
  if (checkCapability(binary)) return ""
  return ` [NOT INSTALLED: run 'apt install ${binary}' or equivalent]`
}

export function probeAllCapabilities(binaries: string[]): Map<string, boolean> {
  const results = new Map<string, boolean>()
  for (const bin of binaries) {
    results.set(bin, checkCapability(bin))
  }
  return results
}

export function requireCapability(binary: string): void {
  if (!checkCapability(binary)) {
    throw new Error(
      `Tool '${binary}' is not installed. ` +
        `Run 'apt install ${binary}' (Kali/Debian) or equivalent for your platform.`,
    )
  }
}

export function requireCapabilities(...binaries: string[]): void {
  const missing = binaries.filter((b) => !checkCapability(b))
  if (missing.length > 0) {
    throw new Error(
      `Required tools not installed: ${missing.join(", ")}. ` +
        `Run 'apt install ${missing.join(" ")}' (Kali/Debian) or equivalent.`,
    )
  }
}

export interface ExecResult {
  stdout: string
  stderr: string
  exitCode: number
}

// ---------------------------------------------------------------------------
// Chain of custody (v2 — HMAC-keyed event chaining via @forcecode/security)
// ---------------------------------------------------------------------------

const custodyServices = new Map<string, CustodyService>()

function getCustodyService(caseDir: string): CustodyService {
  // One service per case directory keeps per-case caches consistent while
  // sharing the machine-wide signing keystore under ~/.forcecode/keys.
  let svc = custodyServices.get(caseDir)
  if (!svc) {
    svc = new CustodyService()
    custodyServices.set(caseDir, svc)
  }
  return svc
}

/** Verify a case's custody chain. Delegates to @forcecode/security. */
export function verifyCustodyChain(caseDir: string) {
  return getCustodyService(caseDir).verify(caseDir)
}

export interface CustodyEntryInput {
  tool: string
  args?: Record<string, unknown>
  inputHash?: string
  outputHash?: string
  operator?: string
  /** Legacy field from the pre-v2 API; stored as a truncated args preview. */
  output?: string
}

/**
 * Append a keyed, chained custody event to <caseDir>/custody.jsonl.
 * Events are signed with the active custody key (see CustodyKeyStore docs).
 */
export function logCustodyEntry(caseDir: string, entry: CustodyEntryInput): void {
  const args = { ...(entry.args ?? {}) }
  if (entry.output) args["output_preview"] = entry.output.substring(0, 1000)
  try {
    getCustodyService(caseDir).append(caseDir, {
      action: entry.tool,
      args,
      inputHash: entry.inputHash ?? "none",
      outputHash: entry.outputHash ?? "none",
      actor: entry.operator,
    })
  } catch (error) {
    // Custody failures must not silently corrupt evidence handling: surface loudly.
    throw new Error(
      `chain-of-custody write failed for '${entry.tool}': ${(error as Error).message}. ` +
        `The operation was NOT recorded; investigate custody key configuration before continuing.`,
    )
  }
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

export interface ExecFileOptions {
  /** Wall-clock budget in ms. Defaults to the limiter's maxExecutionMs. */
  timeout?: number
  maxBuffer?: number
  cwd?: string
  env?: Record<string, string>
}

const DEFAULT_EXEC_TIMEOUT = 30_000

/**
 * The ONLY sanctioned host-process spawn primitive for DFIR tools.
 * Enforces the approved-binary allowlist at the lowest shared layer.
 */
export function execFile(file: string, args: string[], options: ExecFileOptions = {}): ExecResult {
  // HARD BOUNDARY (fail closed): reject shells/interpreters/unapproved binaries.
  sharedPolicy.assertHostBinaryApproved(file)

  const timeout = options.timeout ?? DEFAULT_EXEC_TIMEOUT
  const maxBuffer = options.maxBuffer ?? sharedLimiter.limits.maxOutputBytes

  const mergedEnv = options.env ? { ...process.env, ...options.env } : undefined

  try {
    const stdout = execFileSync(file, args, {
      encoding: "utf-8",
      timeout,
      maxBuffer,
      stdio: ["pipe", "pipe", "pipe"],
      ...(options.cwd ? { cwd: options.cwd } : {}),
      env: mergedEnv,
    })
    return { stdout: stdout || "", stderr: "", exitCode: 0 }
  } catch (error: any) {
    return {
      stdout: error.stdout || "",
      stderr: error.stderr || error.message || "",
      exitCode: error.status || 1,
    }
  }
}

export function execWithCustody(
  caseDir: string,
  tool: string,
  args: Record<string, unknown>,
  file: string,
  execArgs: string[],
  options: ExecFileOptions = {},
): ExecResult {
  // Policy gate FIRST — denied operations never reach custody or execution.
  sharedPolicy.assertHostBinaryApproved(file)

  logCustodyEntry(caseDir, { tool, args })

  const result = execFile(file, execArgs, options)

  const outputHash = result.stdout ? sha256(result.stdout) : "empty"
  logCustodyEntry(caseDir, {
    tool,
    args,
    outputHash,
    output: result.stdout.substring(0, 1000),
  })

  return result
}

function sha256(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex")
}

export interface RunAndLogOptions {
  tool: string
  command: string[]
  ctx: { directory: string; ask: (input: any) => Promise<void> }
  metadata?: Record<string, unknown>
  env?: Record<string, string>
  /**
   * Wall-clock budget for the underlying binary. Previously accepted by tools
   * but silently ignored — now wired through to execFile().
   */
  timeout?: number
  maxBuffer?: number
}

/**
 * Execute a vetted forensic binary on the host with full custody logging.
 * `command[0]` is validated against the approved allowlist; untrusted sample
 * EXECUTION does not belong here — use sandbox_execute / SandboxExecutor.
 */
export async function runAndLog(options: RunAndLogOptions): Promise<ExecResult> {
  const [file, ...args] = options.command

  // Policy gate FIRST — denied operations never reach custody or execution.
  sharedPolicy.assertHostBinaryApproved(file)

  logCustodyEntry(options.ctx.directory, {
    tool: options.tool,
    args: { command: options.command, ...options.metadata },
  })

  const result = execFile(file, args, {
    env: options.env,
    timeout: options.timeout,
    maxBuffer: options.maxBuffer,
  })

  const outputHash = result.stdout ? sha256(result.stdout) : "empty"
  logCustodyEntry(options.ctx.directory, {
    tool: options.tool,
    args: { command: options.command, ...options.metadata },
    outputHash,
    output: result.stdout.substring(0, 1000),
  })

  return result
}

// Shared security primitives re-exported so tools have a single import path.
export { sharedPolicy as executionPolicy, sharedLimiter as resourceLimiter, DirectHostExecutionError, OperationClass }

/** Convenience guard used by evidence-processing tools BEFORE heavy work. */
export function assertEvidenceWithinLimits(path: string, kind: "file" | "archive" = "file"): { bytes: number } {
  return sharedLimiter.assertFileSize(path, kind)
}

/** Truncate oversized tool output through the shared limiter. */
export function limitOutput(text: string): { text: string; truncated: boolean } {
  const out = sharedLimiter.truncateOutput(text)
  return { text: out.text, truncated: out.truncated }
}
