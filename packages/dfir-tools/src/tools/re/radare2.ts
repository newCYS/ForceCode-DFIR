import { tool } from "@opencode-ai/plugin"
import { runAndLog, requireCapability } from "../../lib/exec"

const ANALYSIS_MODES = [
  "info",
  "functions",
  "strings",
  "xrefs-to",
  "disasm-function",
  "imports",
  "exports",
] as const

const R2_COMMANDS: Record<string, string[]> = {
  info: ["aaa", "iI"],
  functions: ["aaa", "aflj"],
  strings: ["aflj", "izj"],
  "xrefs-to": ["aaa"],
  "disasm-function": ["aaa"],
  imports: ["iij"],
  exports: ["iej"],
}

const VALID_ADDR = /^0x[0-9a-fA-F]+$/

export const Radare2 = tool({
  description:
    "Run radare2 in batch mode on a binary for static analysis. Exposes fixed analysis modes " +
    "(info, functions, strings, xrefs-to, disasm-function, imports, exports) to avoid raw r2 " +
    "command injection. This is a read-only analysis tool — no binary patching.",
  args: {
    binary: tool.schema
      .string()
      .describe("Absolute path to the binary to analyze"),
    mode: tool.schema
      .enum([...ANALYSIS_MODES])
      .describe(`Analysis mode: ${ANALYSIS_MODES.join(", ")}`),
    functionAddr: tool.schema
      .string()
      .optional()
      .describe("Function address (hex, e.g. 0x401000) — required for disasm-function and xrefs-to modes"),
    timeout: tool.schema
      .number()
      .optional()
      .describe("Analysis timeout in milliseconds (default: 60000)"),
  },
  async execute(args, ctx) {
    requireCapability("r2")

    if (args.functionAddr && !VALID_ADDR.test(args.functionAddr)) {
      return {
        output: `Error: Invalid function address '${args.functionAddr}'. Must be hex format like 0x401000.`,
        title: "Radare2 Error",
      }
    }

    await ctx.ask({
      permission: "radare2",
      patterns: [args.binary],
      always: [],
      metadata: { tool: "radare2", binary: args.binary, mode: args.mode },
    })

    const r2Commands = buildR2Commands(args.mode, args.functionAddr)
    const cmd = ["r2", "-q", "-e", "cfg.sandbox=true", "-c", r2Commands.join("; "), args.binary]

    const result = await runAndLog({
      tool: "radare2",
      command: cmd,
      ctx,
      timeout: Math.min(Math.max(1000, args.timeout || 60_000), 600_000),
      metadata: { binary: args.binary, mode: args.mode },
    })

    return {
      title: `radare2 ${args.mode}: ${args.binary.split(/[\\/]/).pop()}`,
      output: result.stdout,
      metadata: {
        mode: args.mode,
        exitCode: result.exitCode,
      },
    }
  },
})

function buildR2Commands(mode: string, functionAddr?: string): string[] {
  const base = R2_COMMANDS[mode] || R2_COMMANDS.info

  if (mode === "disasm-function" && functionAddr) {
    return [...base, `pdf @ ${functionAddr}`]
  }

  if (mode === "xrefs-to" && functionAddr) {
    return [...base, `axtj @ ${functionAddr}`]
  }

  return base
}
