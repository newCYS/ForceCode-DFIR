import { tool } from "@opencode-ai/plugin"
import { runAndLog, requireCapability, execFile } from "../../lib/exec"
import { isSandboxContainer } from "../sandbox/sandbox-execute"
import { existsSync, writeFileSync, unlinkSync } from "fs"
import { join } from "path"

const INSPECTION_MODES = ["registers", "stack", "backtrace", "memory-regions", "all"] as const

export const GdbBatch = tool({
  description:
    "GDB batch-mode read-only inspection of a process running inside a Docker sandbox. " +
    "Attaches to a container ID (not a host PID), dumps registers/stack/backtrace/memory-region info, " +
    "and detaches. NEVER writes to process memory, sets no breakpoints that resume with modified state. " +
    "Sandbox-scoped only — cannot attach to arbitrary host processes.",
  args: {
    containerId: tool.schema
      .string()
      .describe("Docker container ID (from sandbox_execute output)"),
    pid: tool.schema
      .number()
      .describe("PID of the process inside the container to inspect"),
    mode: tool.schema
      .enum([...INSPECTION_MODES])
      .describe(`Inspection mode: ${INSPECTION_MODES.join(", ")}`),
    timeout: tool.schema
      .number()
      .optional()
      .describe("Inspection timeout in milliseconds (default: 30000)"),
  },
  async execute(args, ctx) {
    requireCapability("gdb")

    if (!isSandboxContainer(args.containerId)) {
      return {
        output: "Error: containerId is not a live sandbox container. " +
          "gdb_batch only operates against containers created by sandbox_execute in this session.",
        title: "GDB Error",
      }
    }

    await ctx.ask({
      permission: "gdb_batch",
      patterns: [args.containerId],
      always: [],
      metadata: {
        tool: "gdb_batch",
        containerId: args.containerId,
        pid: args.pid,
        mode: args.mode,
      },
    })

    const gdbScript = generateGdbScript(args.mode, args.pid)
    const outputDir = join(ctx.directory, "work", `gdb-${Date.now()}`)
    const scriptPath = join(outputDir, "gdb-batch.txt")
    writeFileSync(scriptPath, gdbScript)

    const containerScriptPath = "/tmp/gdb-batch.txt"

    const cpResult = execFile("docker", [
      "cp", scriptPath, `${args.containerId}:${containerScriptPath}`,
    ])

    if (cpResult.exitCode !== 0) {
      try { unlinkSync(scriptPath) } catch {}
      return {
        output: `Error: Failed to copy GDB script into container: ${cpResult.stderr}`,
        title: "GDB Error",
      }
    }

    const cmd = [
      "docker", "exec",
      args.containerId,
      "gdb", "-batch", "-x", containerScriptPath,
      "-p", String(args.pid),
    ]

    const result = await runAndLog({
      tool: "gdb_batch",
      command: cmd,
      ctx,
      timeout: Math.min(Math.max(1000, args.timeout || 30_000), 300_000),
      metadata: {
        containerId: args.containerId,
        pid: args.pid,
        mode: args.mode,
      },
    })

    execFile("docker", ["exec", args.containerId, "rm", "-f", containerScriptPath])
    try { unlinkSync(scriptPath) } catch {}

    return {
      title: `gdb_batch ${args.mode} (pid ${args.pid})`,
      output: result.stdout,
      metadata: {
        mode: args.mode,
        pid: args.pid,
        containerId: args.containerId,
        exitCode: result.exitCode,
      },
    }
  },
})

function generateGdbScript(mode: string, pid: number): string {
  const lines = [
    `set pagination off`,
    `set confirm off`,
    `attach ${pid}`,
  ]

  if (mode === "registers" || mode === "all") {
    lines.push(`info registers`)
  }

  if (mode === "stack" || mode === "all") {
    lines.push(`x/20x $rsp`)
  }

  if (mode === "backtrace" || mode === "all") {
    lines.push(`bt`)
  }

  if (mode === "memory-regions" || mode === "all") {
    lines.push(`info proc mappings`)
  }

  lines.push(`detach`)
  lines.push(`quit`)

  return lines.join("\n")
}
