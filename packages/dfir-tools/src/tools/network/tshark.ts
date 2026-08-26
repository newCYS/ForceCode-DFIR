import { tool } from "@opencode-ai/plugin"
import { runAndLog, requireCapability, assertEvidenceWithinLimits } from "../../lib/exec"
import { existsSync } from "fs"

export const Tshark = tool({
  description:
    "Analyze a pcap/pcapng capture with tshark. Start with mode='summary' (protocol hierarchy + " +
    "conversations) before narrowing with mode='filter' and a display filter.",
  args: {
    pcap: tool.schema.string().describe("Absolute path to the capture file, must be inside the case's evidence directory"),
    mode: tool.schema.enum(["summary", "filter"]).describe("summary=protocol hierarchy + conversation stats, filter=apply a -Y display filter"),
    filter: tool.schema.string().optional().describe("Display filter for mode='filter', e.g. 'dns' or 'http.request'"),
  },
  async execute(args, ctx) {
    requireCapability("tshark")

    if (!existsSync(args.pcap)) {
      return { output: `Error: Capture file not found: ${args.pcap}`, title: "Pcap Not Found" }
    }
    assertEvidenceWithinLimits(args.pcap)

    await ctx.ask({
      permission: "tshark",
      patterns: [args.pcap],
      always: [],
      metadata: { tool: "tshark", mode: args.mode },
    })

    const cmd =
      args.mode === "summary"
        ? ["tshark", "-r", args.pcap, "-q", "-z", "io,phs", "-z", "conv,tcp", "-z", "conv,ip"]
        : (() => {
            if (!args.filter) throw new Error("mode='filter' requires 'filter'")
            return ["tshark", "-r", args.pcap, "-Y", args.filter]
          })()

    const result = await runAndLog({
      tool: "tshark",
      command: cmd,
      ctx,
      timeout: 300_000,
      metadata: { pcap: args.pcap, mode: args.mode, filter: args.filter },
    })

    return {
      title: `tshark ${args.mode}: ${args.pcap}`,
      output: result.stdout,
      metadata: { mode: args.mode, exitCode: result.exitCode },
    }
  },
})

export const Tcpflow = tool({
  description:
    "Reassemble a pcap's TCP streams into readable application-layer content with tcpflow. Use when " +
    "you need to read the actual reconstructed payload (e.g. an HTTP body) rather than per-frame " +
    "tshark output.",
  args: {
    pcap: tool.schema.string().describe("Absolute path to the capture file, must be inside the case's evidence directory"),
    outputDir: tool.schema.string().describe("Absolute path inside the case's extracted/ directory to write reassembled streams"),
  },
  async execute(args, ctx) {
    requireCapability("tcpflow")

    if (!existsSync(args.pcap)) {
      return { output: `Error: Capture file not found: ${args.pcap}`, title: "Pcap Not Found" }
    }
    assertEvidenceWithinLimits(args.pcap)

    await ctx.ask({
      permission: "tcpflow",
      patterns: [args.pcap],
      always: [],
      metadata: { tool: "tcpflow" },
    })

    const cmd = ["tcpflow", "-r", args.pcap, "-o", args.outputDir]

    const result = await runAndLog({
      tool: "tcpflow",
      command: cmd,
      ctx,
      timeout: 300_000,
      metadata: { pcap: args.pcap, outputDir: args.outputDir },
    })

    return {
      title: `tcpflow: ${args.pcap}`,
      output: result.stdout,
      metadata: { outputDir: args.outputDir, exitCode: result.exitCode },
    }
  },
})
