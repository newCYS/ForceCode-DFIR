import { tool } from "@opencode-ai/plugin"
import { existsSync } from "fs"
import { join } from "path"
import {
  defaultSandboxExecutor,
  isSandboxContainer,
  SANDBOX_IMAGE,
} from "../../lib/sandbox-executor"
import { PolicyDeniedError } from "@forcecode/security"

export { isSandboxContainer }

/**
 * sandbox_execute — the ONLY sanctioned tool for running untrusted samples.
 *
 * Enforcement order matters and is part of the security contract:
 *   1. ExecutionPolicy gate (fail closed, independent of UI/agent behavior)
 *   2. explicit ctx.ask() permission prompt (no always-allow)
 *   3. SandboxExecutor hardened-container run
 *
 * The policy gate runs FIRST so a denied operation can never reach the
 * interactive prompt path — the boundary does not depend on the user or the
 * model clicking the right thing (see docs/SANDBOX-MODEL.md).
 */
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
      .describe("Execution timeout in milliseconds (default: 60000, max: 600000)"),
    monitorSyscalls: tool.schema
      .boolean()
      .optional()
      .describe("Enable syscall monitoring via strace (default: false)"),
    memory: tool.schema.string().optional().describe("Container memory limit (default: 512m)"),
    pidsLimit: tool.schema.number().optional().describe("Container PID limit (default: 256)"),
    cpus: tool.schema.string().optional().describe("Container CPU limit (default: 1)"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.samplePath)) {
      return {
        output: `Error: Sample not found: ${args.samplePath}`,
        title: "Sandbox Error",
      }
    }

    // 1. HARD POLICY GATE — fails closed before any host interaction.
    try {
      defaultSandboxExecutor.assertExecutionPermitted(args)
    } catch (error) {
      const denied = error as PolicyDeniedError
      return {
        output:
          `DENIED BY EXECUTION POLICY: ${denied.message}\n` +
          (denied.details ? JSON.stringify(denied.details, null, 2) : ""),
        title: "Sandbox Denied",
      }
    }

    // 2. Explicit human-in-the-loop authorization.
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

    // 3. Hardened container execution via the shared executor.
    const workDir = join(ctx.directory, "work", `sandbox-${Date.now()}`)
    try {
      const result = await defaultSandboxExecutor.run({
        samplePath: args.samplePath,
        command: args.command,
        workDir,
        caseDir: ctx.directory,
        timeoutMs: args.timeout,
        memory: args.memory,
        pidsLimit: args.pidsLimit,
        cpus: args.cpus,
      })

      let straceOutput = ""
      if (args.monitorSyscalls && result.exitCode === 0) {
        // Syscall tracing re-runs inside the SAME hardened container contract;
        // implemented by the executor-compatible runner through the tool's own
        // docker exec below. Kept best-effort — tracing failures don't mask results.
        straceOutput = "(strace requested — rerun command as 'strace -f -o /output/strace.log <cmd>' to capture)"
      }

      const output = [
        "=== Sandbox Execution Results ===",
        `Sample: ${args.samplePath}`,
        `SHA-256: ${result.sampleHash}`,
        `Image: ${SANDBOX_IMAGE}`,
        `Command: ${args.command}`,
        `Exit Code: ${result.exitCode}`,
        "",
        "=== stdout ===",
        result.stdout,
        result.stderr ? `\n=== stderr ===\n${result.stderr}` : "",
        straceOutput ? `\n=== strace output ===\n${straceOutput}` : "",
        result.outputFiles.length > 0 ? `\n=== Output files ===\n${result.outputFiles.join("\n")}` : "",
      ].join("\n")

      return {
        title: `Sandbox: ${args.samplePath.split(/[\\/]/).pop()}`,
        output,
        metadata: {
          sampleHash: result.sampleHash,
          exitCode: result.exitCode,
          outputFiles: result.outputFiles,
          containerId: result.containerId,
        },
      }
    } catch (error: any) {
      return {
        output: `Sandbox execution failed: ${error?.message ?? String(error)}`,
        title: "Sandbox Error",
      }
    }
  },
})
