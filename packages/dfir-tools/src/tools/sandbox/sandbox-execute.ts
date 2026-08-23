import { tool } from "@opencode-ai/plugin"
import { execFileSync } from "child_process"
import { existsSync, readFileSync, mkdirSync, readdirSync, copyFileSync } from "fs"
import { join, basename } from "path"
import { createHash } from "crypto"
import { logCustodyEntry } from "../../lib/exec"

const SANDBOX_IMAGE = "forcecode-sandbox:latest"
const CONTAINER_PREFIX = "forcecode-sandbox-"
const DEFAULT_TIMEOUT = 60000
const DEFAULT_MEMORY = "512m"
const DEFAULT_PIDS_LIMIT = 256
const DEFAULT_CPUS = "1"

const liveContainers = new Set<string>()

export function isSandboxContainer(containerId: string): boolean {
  return liveContainers.has(containerId)
}

function computeHash(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex")
}

function ensureDockerAvailable(): void {
  try {
    execFileSync("docker", ["info"], { encoding: "utf-8", stdio: "pipe", timeout: 10000 })
  } catch {
    throw new Error(
      "Docker is not available. Install Docker Desktop with WSL2 integration, or run " +
        "'sudo service docker start' inside Kali if using native dockerd-in-WSL2."
    )
  }
}

/**
 * Removes any forcecode-sandbox-* containers left over from a previous run that ended
 * abnormally (e.g. the host process was killed before its `finally` cleanup ran). Runs once
 * at module load rather than per-call, since it's a startup-hygiene check, not a per-execution
 * one. Best-effort: a failure here should never block a fresh sandbox_execute call.
 */
function reapOrphanContainers(): void {
  try {
    const output = execFileSync(
      "docker",
      ["ps", "-a", "--filter", `name=${CONTAINER_PREFIX}`, "--format", "{{.Names}}"],
      { encoding: "utf-8", stdio: "pipe", timeout: 10000 }
    )
    const names = output.split("\n").map((n) => n.trim()).filter(Boolean)
    for (const name of names) {
      try {
        execFileSync("docker", ["rm", "-f", name], { encoding: "utf-8", stdio: "pipe", timeout: 10000 })
      } catch {
        // best effort; one stuck container shouldn't block reaping the rest
      }
    }
  } catch {
    // docker may not be available yet at module load time — that's fine, ensureDockerAvailable()
    // will surface a clear error when a tool call actually needs it.
  }
}
reapOrphanContainers()

interface SandboxOptions {
  memory?: string
  pidsLimit?: number
  cpus?: string
}

/**
 * Copies the sample into its own scratch input directory rather than mounting the sample's
 * entire parent directory into the container. Mounting the parent would give a hostile sample
 * read access to every sibling file in that directory (other case evidence, other samples),
 * not just itself — this keeps the container's view scoped to exactly one file.
 */
function stageSampleForSandbox(samplePath: string, workDir: string): { stagedDir: string; stagedName: string } {
  const stagedDir = join(workDir, "input")
  mkdirSync(stagedDir, { recursive: true })
  const stagedName = basename(samplePath)
  copyFileSync(samplePath, join(stagedDir, stagedName))
  return { stagedDir, stagedName }
}

function buildSandboxContainer(
  stagedDir: string,
  outputDir: string,
  options: SandboxOptions = {}
): string {
  const containerId = `${CONTAINER_PREFIX}${Date.now()}`

  const args = [
    "run", "-d",
    "--name", containerId,
    "--network", "none",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
    "--read-only",
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
    "--tmpfs", "/work:rw,nosuid,size=256m",
    "--tmpfs", "/run-exec:rw,exec,nosuid,size=64m",
    "--memory", options.memory || DEFAULT_MEMORY,
    "--memory-swap", options.memory || DEFAULT_MEMORY, // disable swap beyond the memory limit
    "--pids-limit", String(options.pidsLimit || DEFAULT_PIDS_LIMIT),
    "--cpus", options.cpus || DEFAULT_CPUS,
    "-v", `${stagedDir}:/evidence:ro`,
    "-v", `${outputDir}:/output:rw`,
    "-w", "/work",
    SANDBOX_IMAGE,
    "sleep", "infinity",
  ]

  try {
    execFileSync("docker", args, { encoding: "utf-8", stdio: "pipe", timeout: 30000 })
    liveContainers.add(containerId)
    return containerId
  } catch (error: any) {
    throw new Error(`Failed to create sandbox container: ${error.stderr || error.message}`)
  }
}

function executeInContainer(
  containerId: string,
  command: string,
  timeout: number
): { stdout: string; stderr: string; exitCode: number } {
  const args = [
    "exec",
    "-w", "/work",
    containerId,
    "sh", "-c", command,
  ]

  try {
    const stdout = execFileSync("docker", args, {
      encoding: "utf-8",
      stdio: "pipe",
      timeout,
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

function destroyContainer(containerId: string): void {
  liveContainers.delete(containerId)
  try {
    execFileSync("docker", ["rm", "-f", containerId], {
      encoding: "utf-8",
      stdio: "pipe",
      timeout: 10000,
    })
  } catch {
    // Best effort cleanup
  }
}

export const sandboxExecute = tool({
  description:
    "Execute a suspicious file in an isolated Docker sandbox with network disabled. " +
    "REQUIRES explicit permission prompt — this is the only sanctioned path for running " +
    "untrusted samples. All invocations are logged to chain-of-custody. " +
    "Primary agent only — subagents must request this through the Lead Investigator.",
  args: {
    samplePath: tool.schema
      .string()
      .describe("Absolute path to the suspicious file (must be inside case's evidence directory)"),
    command: tool.schema
      .string()
      .describe("Command to execute inside the sandbox (e.g. './sample', 'wine /evidence/sample.exe')"),
    timeout: tool.schema
      .number()
      .optional()
      .describe("Execution timeout in milliseconds (default: 60000)"),
    monitorSyscalls: tool.schema
      .boolean()
      .optional()
      .describe("Enable syscall monitoring via strace (default: false)"),
    memory: tool.schema
      .string()
      .optional()
      .describe("Container memory limit (default: 512m)"),
    pidsLimit: tool.schema
      .number()
      .optional()
      .describe("Container PID limit (default: 256)"),
    cpus: tool.schema
      .string()
      .optional()
      .describe("Container CPU limit (default: 1)"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.samplePath)) {
      return {
        output: `Error: Sample not found: ${args.samplePath}`,
        title: "Sandbox Error",
      }
    }

    await ctx.ask({
      permission: "sandbox_execute",
      patterns: [args.samplePath],
      always: [],
      metadata: {
        tool: "sandbox_execute",
        sample: args.samplePath,
        command: args.command,
        WARNING: "This will execute an untrusted file in an isolated container.",
      },
    })

    ensureDockerAvailable()

    const sampleContent = readFileSync(args.samplePath)
    const sampleHash = computeHash(sampleContent)

    const workDir = join(ctx.directory, "work", `sandbox-${Date.now()}`)
    const outputDir = join(workDir, "output")
    mkdirSync(outputDir, { recursive: true })

    const { stagedDir, stagedName } = stageSampleForSandbox(args.samplePath, workDir)

    let containerId: string
    try {
      containerId = buildSandboxContainer(stagedDir, outputDir, {
        memory: args.memory,
        pidsLimit: args.pidsLimit,
        cpus: args.cpus,
      })
    } catch (error: any) {
      return {
        output: `Failed to create sandbox: ${error.message}`,
        title: "Sandbox Error",
      }
    }

    const timeout = args.timeout || DEFAULT_TIMEOUT

    try {
      // args.command may reference the sample by its original basename (e.g. './sample.exe') —
      // it now lives at /evidence/<stagedName> inside the container, same basename, different dir.
      let result = executeInContainer(containerId, args.command, timeout)

      let straceOutput = ""
      if (args.monitorSyscalls) {
        const straceResult = executeInContainer(
          containerId,
          `strace -f -o /output/strace.log ${args.command}`,
          timeout
        )
        straceOutput = straceResult.stdout || straceResult.stderr
      }

      logCustodyEntry(ctx.directory, {
        tool: "sandbox_execute",
        args: {
          samplePath: args.samplePath,
          stagedName,
          command: args.command,
          timeout,
          monitorSyscalls: args.monitorSyscalls,
        },
        inputHash: sampleHash,
        outputHash: result.stdout ? computeHash(result.stdout) : "empty",
      })

      const outputFiles = existsSync(outputDir)
        ? readdirSync(outputDir).filter((f: string) => f !== ".")
        : []

      const output = [
        "=== Sandbox Execution Results ===",
        `Sample: ${args.samplePath}`,
        `SHA-256: ${sampleHash}`,
        `Command: ${args.command}`,
        `Timeout: ${timeout}ms`,
        `Exit Code: ${result.exitCode}`,
        "",
        "=== stdout ===",
        result.stdout,
        result.stderr ? `\n=== stderr ===\n${result.stderr}` : "",
        straceOutput ? `\n=== strace output ===\n${straceOutput}` : "",
        outputFiles.length > 0 ? `\n=== Output files ===\n${outputFiles.join("\n")}` : "",
      ].join("\n")

      return {
        title: `Sandbox: ${args.samplePath.split(/[\\/]/).pop()}`,
        output,
        metadata: {
          sampleHash,
          exitCode: result.exitCode,
          outputFiles,
          containerId,
        },
      }
    } finally {
      destroyContainer(containerId)
    }
  },
})
