import { tool } from "@opencode-ai/plugin"
import { execWithCustody, assertEvidenceWithinLimits } from "../lib/exec"
import { multiHash, hashFile } from "../lib/hash"
import { existsSync, statSync } from "fs"
import { basename } from "path"

export const hashingTool = tool({
  description:
    "Compute cryptographic hashes (SHA-256, SHA-1, MD5) for files. Essential for evidence integrity verification and chain-of-custody documentation.",
  args: {
    target: tool.schema.string().describe("Path to the file to hash"),
    algorithm: tool.schema.string().optional().describe("Hash algorithm: sha256, sha1, md5, all (default: all)"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.target)) {
      return { output: `Error: File not found: ${args.target}`, title: "File Not Found" }
    }

    const stat = statSync(args.target)
    const name = basename(args.target)
    const algorithm = args.algorithm || "all"

    let hashes: Record<string, string>

    if (algorithm === "all") {
      hashes = multiHash(args.target)
    } else {
      hashes = {
        [algorithm]: hashFile(args.target, algorithm as any),
      }
    }

    const output = [
      `File: ${name}`,
      `Path: ${args.target}`,
      `Size: ${stat.size.toLocaleString()} bytes (${(stat.size / 1024).toFixed(2)} KB)`,
      `Modified: ${stat.mtime.toISOString()}`,
      "",
      "=== Cryptographic Hashes ===",
      ...Object.entries(hashes).map(([algo, hash]) => `${algo.toUpperCase().padEnd(8)}: ${hash}`),
    ].join("\n")

    return {
      title: `Hash: ${name}`,
      output,
      metadata: {
        target: args.target,
        size: stat.size,
        hashes,
      },
    }
  },
})

export const hashDirectory = tool({
  description:
    "Compute hashes for all files in a directory. Useful for batch evidence processing and integrity verification.",
  args: {
    target: tool.schema.string().describe("Path to the directory to hash"),
    pattern: tool.schema.string().optional().describe("File pattern to match (e.g., *.exe, *.dll)"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.target)) {
      return { output: `Error: Directory not found: ${args.target}`, title: "Directory Not Found" }
    }

    const pattern = args.pattern || "*"

    // argv-only invocation of find; both `find` and `sha256sum` are on the
    // approved host-binary allowlist and no shell interprets the pattern.
    const result = execWithCustody(ctx.directory, "hash-directory", { target: args.target, pattern }, "find", [
      args.target,
      "-type",
      "f",
      "-name",
      pattern,
      "-exec",
      "sha256sum",
      "{}",
      "\\;",
    ])

    const lines = result.stdout.split("\n").filter((l) => l.trim())

    const output = [
      `Directory: ${args.target}`,
      `Pattern: ${pattern}`,
      `Files hashed: ${lines.length}`,
      "",
      "=== File Hashes ===",
      ...lines.map((line) => {
        const [hash, ...pathParts] = line.split(/\s+/)
        return `${hash}  ${pathParts.join(" ")}`
      }),
    ].join("\n")

    return {
      title: `Hashed ${lines.length} files`,
      output,
      metadata: {
        target: args.target,
        pattern,
        fileCount: lines.length,
      },
    }
  },
})
