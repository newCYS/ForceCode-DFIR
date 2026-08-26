import { tool } from "@opencode-ai/plugin"
import { execWithCustody, assertEvidenceWithinLimits } from "../lib/exec"
import { multiHash } from "../lib/hash"
import { existsSync } from "fs"
import { basename } from "path"

export const fileIdentification = tool({
  description:
    "Identify file type using the `file` command, `pefile` for PE analysis, and magic number identification. Returns file type, magic bytes, and hashes.",
  args: {
    target: tool.schema.string().describe("Path to the file to identify"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.target)) {
      return { output: `Error: File not found: ${args.target}`, title: "File Not Found" }
    }
    assertEvidenceWithinLimits(args.target)

    const hashes = multiHash(args.target)

    const fileResult = execWithCustody(ctx.directory, "file", { target: args.target }, "file", ["-b", args.target])

    const magicResult = execWithCustody(ctx.directory, "file-magic", { target: args.target }, "file", [
      "-b",
      "--mime-type",
      args.target,
    ])

    const name = basename(args.target)

    const output = [
      `File: ${name}`,
      `Path: ${args.target}`,
      "",
      "=== Identification ===",
      `Type: ${fileResult.stdout.trim()}`,
      `MIME: ${magicResult.stdout.trim()}`,
      "",
      "=== Hashes ===",
      `SHA-256: ${hashes.sha256}`,
      `SHA-1:   ${hashes.sha1}`,
      `MD5:     ${hashes.md5}`,
    ].join("\n")

    return {
      title: `File: ${name}`,
      output,
      metadata: {
        filePath: args.target,
        fileType: fileResult.stdout.trim(),
        mimeType: magicResult.stdout.trim(),
        hashes,
      },
    }
  },
})
