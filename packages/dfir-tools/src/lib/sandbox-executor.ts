/**
 * ForceCode DFIR — SandboxExecutor.
 *
 * THE single sanctioned path for executing untrusted forensic artifacts.
 * Every dynamic execution must flow: Agent → ExecutionPolicy → SandboxExecutor
 * → container runtime. There is deliberately no API here that runs anything on
 * the host: `run()` only ever spawns the container runtime CLI with a hardened
 * argv, and the runtime binary itself is validated by ExecutionPolicy.
 *
 * Container hardening (see docs/SANDBOX-MODEL.md):
 *   --network none, --cap-drop ALL, no-new-privileges, read-only rootfs,
 *   noexec tmpfs for /tmp, memory/pids/cpu ceilings, evidence staged via
 *   copy-scoped bind mounts (never parent directories).
 *
 * The docker runner is injectable so regression tests can assert the exact
 * argv contract WITHOUT requiring a live Docker daemon (and without weakening
 * the boundary under test).
 */

import { execFileSync } from "child_process"
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync } from "fs"
import { basename, join } from "path"
import { createHash } from "crypto"
import { CustodyService, PolicyDeniedError, executionPolicy } from "@forcecode/security"

export interface SandboxRunResult {
  stdout: string
  stderr: string
  exitCode: number
  containerId: string
  sampleHash: string
  outputFiles: string[]
}

export interface SandboxRunRequest {
  /** Absolute path to the untrusted sample (copied into the container). */
  samplePath: string
  /** Command to execute INSIDE the container (e.g. "./sample --dump"). */
  command: string
  workDir: string
  /** Case directory for custody logging (optional; logging skipped if absent). */
  caseDir?: string
  timeoutMs?: number
  memory?: string
  pidsLimit?: number
  cpus?: string
}

/** Minimal runner abstraction = the container runtime control plane. */
export type ContainerRunner = (args: string[], timeoutMs: number) => { stdout: string; stderr: string; exitCode: number }

function defaultRunner(args: string[], timeoutMs: number) {
  try {
    const stdout = execFileSync("docker", args, { encoding: "utf-8", stdio: "pipe", timeout: timeoutMs })
    return { stdout: stdout || "", stderr: "", exitCode: 0 }
  } catch (error: any) {
    return { stdout: error.stdout || "", stderr: error.stderr || error.message || "", exitCode: error.status || 1 }
  }
}

export const SANDBOX_IMAGE = "forcecode-sandbox:latest"
export const CONTAINER_PREFIX = "forcecode-sandbox-"

const DEFAULT_TIMEOUT = 60_000
const DEFAULT_MEMORY = "512m"
const DEFAULT_PIDS_LIMIT = 256
const DEFAULT_CPUS = "1"

/** Live containers created by this process; used to fence gdb_batch etc. */
const liveContainers = new Set<string>()

export function isSandboxContainer(containerId: string): boolean {
  return liveContainers.has(containerId)
}

export class SandboxExecutor {
  private readonly runner: ContainerRunner
  private readonly custody: CustodyService

  constructor(options: { runner?: ContainerRunner; custody?: CustodyService } = {}) {
    this.runner = options.runner ?? defaultRunner
    this.custody = options.custody ?? new CustodyService()
  }

  /**
   * Policy gate. Throws before ANY host interaction when:
   *  - deployment mode is AIR_GAPPED (no runtimes at all), or
   *  - the caller attempts to smuggle a host-shell invocation through the
   *    command field referencing interpreter paths (defense in depth — the
   *    command string executes inside the container, never on the host).
   */
  assertExecutionPermitted(request: Pick<SandboxRunRequest, "command">): void {
    executionPolicy.assertSandboxExecutionAllowed("sandbox_execute")
    // The container has no shell escapes to the host by construction, but we
    // still refuse obviously malformed requests that attempt to invoke the
    // HOST runtime recursively (e.g. command="docker ...").
    if (/^\s*docker\b/i.test(request.command)) {
      throw new PolicyDeniedError("sandbox_execution", "recursive container-runtime invocation is not permitted inside the sandbox", {
        tool: "sandbox_execute",
      })
    }
  }

  /**
   * Execute an untrusted sample inside a disposable hardened container.
   * Host impact is limited to: reading the sample file, writing workDir/output,
   * and invoking the container runtime CLI. Nothing else.
   */
  async run(request: SandboxRunRequest): Promise<SandboxRunResult> {
    this.assertExecutionPermitted(request)

    if (!existsSync(request.samplePath)) {
      throw new PolicyDeniedError("sandbox_execution", `sample not found: ${request.samplePath}`, { tool: "sandbox_execute" })
    }

    // Runtime availability probe (finite timeout).
    const info = this.runner(["info"], 10_000)
    if (info.exitCode !== 0) {
      throw new PolicyDeniedError(
        "sandbox_execution",
        "container runtime unavailable — install/start Docker before requesting sandbox execution",
        { tool: "sandbox_execute" },
      )
    }

    const sampleContent = readFileSync(request.samplePath)
    const sampleHash = createHash("sha256").update(sampleContent).digest("hex")

    const workDir = request.workDir
    const outputDir = join(workDir, "output")
    mkdirSync(outputDir, { recursive: true })

    // Stage the sample in its own scratch dir (never mount its parent).
    const stagedDir = join(workDir, "input")
    mkdirSync(stagedDir, { recursive: true })
    const stagedName = basename(request.samplePath)
    copyFileSync(request.samplePath, join(stagedDir, stagedName))

    const containerId = `${CONTAINER_PREFIX}${Date.now()}`
    const timeoutMs = Math.min(Math.max(1000, request.timeoutMs ?? DEFAULT_TIMEOUT), 600_000)

    const createArgs = [
      "run",
      "-d",
      "--name",
      containerId,
      "--network",
      "none",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges",
      "--read-only",
      "--tmpfs",
      "/tmp:rw,noexec,nosuid,size=64m",
      "--tmpfs",
      "/work:rw,nosuid,size=256m",
      "--tmpfs",
      "/run-exec:rw,exec,nosuid,size=64m",
      "--memory",
      request.memory || DEFAULT_MEMORY,
      "--memory-swap",
      request.memory || DEFAULT_MEMORY,
      "--pids-limit",
      String(request.pidsLimit || DEFAULT_PIDS_LIMIT),
      "--cpus",
      request.cpus || DEFAULT_CPUS,
      "-v",
      `${stagedDir}:/evidence:ro`,
      "-v",
      `${outputDir}:/output:rw`,
      "-w",
      "/work",
      SANDBOX_IMAGE,
      "sleep",
      "infinity",
    ]

    const created = this.runner(createArgs, 30_000)
    if (created.exitCode !== 0) {
      throw new PolicyDeniedError("sandbox_execution", `failed to create sandbox container: ${created.stderr.slice(0, 300)}`, {
        tool: "sandbox_execute",
      })
    }
    liveContainers.add(containerId)

    try {
      // Command executes INSIDE the container via argv (sh -c <string> is the
      // container's own shell, not a host shell).
      const execArgs = ["exec", "-w", "/work", containerId, "sh", "-c", request.command]
      const result = this.runner(execArgs, timeoutMs)

      const outputFiles = existsSync(outputDir) ? readdirSync(outputDir) : []

      if (request.caseDir) {
        this.custody.append(request.caseDir, {
          action: "sandbox_execution",
          args: {
            samplePath: request.samplePath,
            command: request.command,
            timeoutMs,
            image: SANDBOX_IMAGE,
          },
          inputHash: sampleHash,
          outputHash: result.stdout ? createHash("sha256").update(result.stdout).digest("hex") : "empty",
        })
      }

      return {
        stdout: result.stdout,
        stderr: result.stderr,
        exitCode: result.exitCode,
        containerId,
        sampleHash,
        outputFiles,
      }
    } finally {
      liveContainers.delete(containerId)
      this.runner(["rm", "-f", containerId], 10_000)
    }
  }
}

/** Shared executor instance used by the sandbox_execute tool. */
export const defaultSandboxExecutor = new SandboxExecutor()
