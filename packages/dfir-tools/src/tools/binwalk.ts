import { tool } from "@opencode-ai/plugin"
import { execWithCustody } from "../lib/exec"
import { existsSync, mkdirSync } from "fs"
import { join } from "path"

export const binwalkScan = tool({
  description:
    "Analyze firmware and binary files using BinWalk. Identifies embedded file types, signatures, and compressed data. Useful for firmware analysis and binary carving.",
  args: {
    target: tool.schema.string().describe("Path to the binary/firmware file to analyze"),
    extract: tool.schema.boolean().optional().describe("Extract identified files (default: false)"),
    outputDir: tool.schema.string().optional().describe("Directory to extract files to"),
    depth: tool.schema.number().optional().describe("Maximum recursion depth (default: 8"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.target)) {
      return { output: `Error: File not found: ${args.target}`, title: "File Not Found" }
    }

    const extract = args.extract || false
    const depth = args.depth || 8

    let command = `binwalk -B -d ${depth}`
    if (extract) {
      const outputDir = args.outputDir || join(ctx.directory, "work", "binwalk-extract")
      mkdirSync(outputDir, { recursive: true })
      command = `binwalk -e -d ${depth} -C "${outputDir}" "${args.target}"`
    } else {
      command = `binwalk -B -d ${depth} "${args.target}"`
    }

    const result = execWithCustody(
      ctx.directory,
      "binwalk",
      { target: args.target, extract, depth, outputDir: args.outputDir },
      command
    )

    const output = [
      `File: ${args.target}`,
      `Mode: ${extract ? "Extract" : "Scan"}`,
      "",
      "=== BinWalk Results ===",
      result.stdout,
      result.stderr ? `\n=== Warnings ===\n${result.stderr}` : "",
    ].join("\n")

    return {
      title: `BinWalk: ${args.target.split(/[\\/]/).pop()}`,
      output,
      metadata: {
        target: args.target,
        extract,
        depth,
      },
    }
  },
})
