import { execSync, execFileSync, type ExecSyncOptions } from "child_process"
import { appendFileSync, mkdirSync, existsSync, readFileSync, writeFileSync } from "fs"
import { join } from "path"
import { createHash } from "crypto"

const capabilityCache = new Map<string, boolean>()

export function checkCapability(binary: string): boolean {
  if (capabilityCache.has(binary)) return capabilityCache.get(binary)!

  try {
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
      `Run 'apt install ${binary}' (Kali/Debian) or equivalent for your platform.`
    )
  }
}

export function requireCapabilities(...binaries: string[]): void {
  const missing = binaries.filter((b) => !checkCapability(b))
  if (missing.length > 0) {
    throw new Error(
      `Required tools not installed: ${missing.join(", ")}. ` +
      `Run 'apt install ${missing.join(" ")}' (Kali/Debian) or equivalent.`
    )
  }
}

export interface ExecResult {
  stdout: string
  stderr: string
  exitCode: number
}

export interface ExecOptions extends ExecSyncOptions {
  timeout?: number
  maxBuffer?: number
}

const CUSTODY_LOG = "custody.jsonl"

function getCustodyPath(caseDir: string): string {
  return join(caseDir, CUSTODY_LOG)
}

function computePreviousHash(caseDir: string): string {
  const logPath = getCustodyPath(caseDir)
  if (!existsSync(logPath)) return "0".repeat(64)
  const content = readFileSync(logPath, "utf-8").trim()
  if (!content) return "0".repeat(64)
  const lines = content.split("\n")
  const lastLine = lines[lines.length - 1]
  try {
    const entry = JSON.parse(lastLine)
    return entry.hash || "0".repeat(64)
  } catch {
    return "0".repeat(64)
  }
}

function sha256(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex")
}

export function logCustodyEntry(
  caseDir: string,
  entry: {
    tool: string
    args: Record<string, unknown>
    inputHash?: string
    outputHash?: string
    output?: string
    operator?: string
  }
): void {
  const logPath = getCustodyPath(caseDir)
  const previousHash = computePreviousHash(caseDir)

  const custodyEntry = {
    timestamp: new Date().toISOString(),
    tool: entry.tool,
    args: entry.args,
    inputHash: entry.inputHash || "none",
    outputHash: entry.outputHash || "none",
    operator: entry.operator || process.env.USER || "unknown",
    previousHash,
    hash: "",
  }

  const contentToHash = JSON.stringify({
    ...custodyEntry,
    hash: undefined,
  })
  custodyEntry.hash = sha256(contentToHash)

  if (!existsSync(caseDir)) {
    mkdirSync(caseDir, { recursive: true })
  }

  appendFileSync(logPath, JSON.stringify(custodyEntry) + "\n")
}

export interface ExecFileOptions {
  timeout?: number
  maxBuffer?: number
  cwd?: string
  env?: Record<string, string>
}

export function execFile(
  file: string,
  args: string[],
  options: ExecFileOptions = {}
): ExecResult {
  const { timeout = 30000, maxBuffer = 10 * 1024 * 1024, ...execOptions } = options

  const mergedEnv = options.env
    ? { ...process.env, ...options.env }
    : undefined

  try {
    const stdout = execFileSync(file, args, {
      encoding: "utf-8",
      timeout,
      maxBuffer,
      stdio: ["pipe", "pipe", "pipe"],
      ...execOptions,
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
  options: ExecFileOptions = {}
): ExecResult {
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

export interface RunAndLogOptions {
  tool: string
  command: string[]
  ctx: { directory: string; ask: (input: any) => Promise<void> }
  metadata?: Record<string, unknown>
  env?: Record<string, string>
}

export async function runAndLog(options: RunAndLogOptions): Promise<ExecResult> {
  const [file, ...args] = options.command

  logCustodyEntry(options.ctx.directory, {
    tool: options.tool,
    args: { command: options.command, ...options.metadata },
  })

  const result = execFile(file, args, { env: options.env })

  const outputHash = result.stdout ? sha256(result.stdout) : "empty"
  logCustodyEntry(options.ctx.directory, {
    tool: options.tool,
    args: { command: options.command, ...options.metadata },
    outputHash,
    output: result.stdout.substring(0, 1000),
  })

  return result
}

export interface CustodyVerification {
  valid: boolean
  totalEntries: number
  brokenAt?: number
  error?: string
}

export function verifyCustodyChain(caseDir: string): CustodyVerification {
  const logPath = getCustodyPath(caseDir)
  if (!existsSync(logPath)) {
    return { valid: true, totalEntries: 0 }
  }

  const content = readFileSync(logPath, "utf-8").trim()
  if (!content) {
    return { valid: true, totalEntries: 0 }
  }

  const lines = content.split("\n")
  const entries: Array<{ hash: string; previousHash: string; index: number }> = []

  for (let i = 0; i < lines.length; i++) {
    try {
      const entry = JSON.parse(lines[i])
      entries.push({
        hash: entry.hash,
        previousHash: entry.previousHash,
        index: i,
      })
    } catch {
      return {
        valid: false,
        totalEntries: lines.length,
        brokenAt: i,
        error: `Invalid JSON at line ${i + 1}`,
      }
    }
  }

  for (let i = 1; i < entries.length; i++) {
    if (entries[i].previousHash !== entries[i - 1].hash) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAt: i,
        error: `Chain broken at entry ${i + 1}: expected previousHash=${entries[i - 1].hash}, got ${entries[i].previousHash}`,
      }
    }
  }

  return { valid: true, totalEntries: entries.length }
}
