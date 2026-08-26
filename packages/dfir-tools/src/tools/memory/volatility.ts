import { tool } from "@opencode-ai/plugin"
import { runAndLog, requireCapability, assertEvidenceWithinLimits } from "../../lib/exec"
import { hashFile } from "../../lib/hash"
import { existsSync } from "fs"

const KNOWN_PLUGINS = [
  "windows.info",
  "windows.pslist",
  "windows.pstree",
  "windows.malfind",
  "windows.netscan",
  "windows.hivelist",
  "windows.registry.printkey",
  "windows.dumpfiles",
  "windows.cmdline",
  "windows.dlllist",
  "linux.info",
  "linux.pslist",
  "linux.pstree",
  "linux.bash",
  "linux.netscan",
] as const

export const Volatility = tool({
  description:
    "Run a volatility3 plugin against a memory image (.mem/.raw/.vmem/.dmp). Always run windows.info " +
    "or linux.info first on a new image to confirm the OS/profile before running analysis plugins.",
  args: {
    image: tool.schema.string().describe("Absolute path to the memory image, must be inside the case's evidence directory"),
    plugin: tool.schema
      .string()
      .describe(`Volatility3 plugin name, e.g. one of: ${KNOWN_PLUGINS.join(", ")} (others are allowed but flagged as unverified)`),
    args: tool.schema.array(tool.schema.string()).optional().describe("Extra plugin-specific arguments, e.g. ['--pid', '4120']"),
  },
  async execute(args, ctx) {
    requireCapability("vol3")

    if (!existsSync(args.image)) {
      return { output: `Error: Memory image not found: ${args.image}`, title: "Image Not Found" }
    }
    assertEvidenceWithinLimits(args.image)

    await ctx.ask({
      permission: "volatility3",
      patterns: [args.image],
      always: [],
      metadata: { tool: "volatility3", plugin: args.plugin },
    })

    const imageHash = hashFile(args.image)
    const cmd = ["vol3", "-f", args.image, args.plugin, ...(args.args ?? [])]

    // Memory analysis is slow; give it an explicit generous budget instead of
    // silently falling back to the 30s default (which previously truncated runs).
    const result = await runAndLog({
      tool: "volatility3",
      command: cmd,
      ctx,
      timeout: 600_000,
      metadata: { plugin: args.plugin, imageHash },
    })

    return {
      title: `volatility3 ${args.plugin}`,
      output: result.stdout,
      metadata: {
        plugin: args.plugin,
        imageHash,
        exitCode: result.exitCode,
      },
    }
  },
})
