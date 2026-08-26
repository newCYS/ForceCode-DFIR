import { tool } from "@opencode-ai/plugin"
import { execWithCustody, assertEvidenceWithinLimits } from "../lib/exec"
import { existsSync } from "fs"

export const stringsExtract = tool({
  description:
    "Extract printable strings from a binary file using the `strings` command. Useful for finding embedded text, URLs, IPs, and other indicators in malware samples or artifacts.",
  args: {
    target: tool.schema.string().describe("Path to the file to extract strings from"),
    minLength: tool.schema.number().optional().describe("Minimum string length (default: 4"),
    encoding: tool.schema.string().optional().describe("Character encoding: ascii, unicode, both (default: ascii"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.target)) {
      return { output: `Error: File not found: ${args.target}`, title: "File Not Found" }
    }
    assertEvidenceWithinLimits(args.target)

    const minLen = args.minLength || 4
    const encoding = args.encoding || "ascii"

    const execArgs = ["-n", String(minLen)]
    if (encoding === "unicode") execArgs.push("-e", "l")
    else if (encoding === "both") execArgs.push("-e", "a", "-e", "l")
    execArgs.push(args.target)

    const result = execWithCustody(ctx.directory, "strings", { target: args.target, minLength: minLen, encoding }, "strings", execArgs)

    const lines = result.stdout.split("\n").filter((l) => l.trim())
    const totalStrings = lines.length

    const ipPattern = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g
    const urlPattern = /https?:\/\/[^\s]+/g
    const emailPattern = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g

    const ips = [...new Set(lines.join("\n").match(ipPattern) || [])]
    const urls = [...new Set(lines.join("\n").match(urlPattern) || [])]
    const emails = [...new Set(lines.join("\n").match(emailPattern) || [])]

    const output = [
      `File: ${args.target}`,
      `Strings found: ${totalStrings}`,
      "",
      "=== Extracted Strings ===",
      lines.slice(0, 500).join("\n"),
      totalStrings > 500 ? `\n... (${totalStrings - 500} more strings truncated)` : "",
      "",
    ]

    if (ips.length > 0) {
      output.push("=== IP Addresses Found ===", ...ips, "")
    }
    if (urls.length > 0) {
      output.push("=== URLs Found ===", ...urls, "")
    }
    if (emails.length > 0) {
      output.push("=== Email Addresses Found ===", ...emails, "")
    }

    return {
      title: `Strings: ${totalStrings} found`,
      output: output.join("\n"),
      metadata: {
        target: args.target,
        totalStrings,
        ips,
        urls,
        emails,
      },
    }
  },
})
