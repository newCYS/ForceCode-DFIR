import { tool } from "@opencode-ai/plugin"
import { execWithCustody, assertEvidenceWithinLimits } from "../lib/exec"
import { existsSync } from "fs"

export const exiftoolExtract = tool({
  description:
    "Extract metadata from files using ExifTool. Supports images, documents, executables, and many other file types. Returns comprehensive metadata including timestamps, GPS coordinates, camera info, and more.",
  args: {
    target: tool.schema.string().describe("Path to the file to extract metadata from"),
    format: tool.schema.string().optional().describe("Output format: json, csv, text (default: json)"),
    all: tool.schema.boolean().optional().describe("Extract all metadata (default: true"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.target)) {
      return { output: `Error: File not found: ${args.target}`, title: "File Not Found" }
    }
    assertEvidenceWithinLimits(args.target)

    const format = args.format || "json"
    const all = args.all !== false

    const execArgs: string[] = []
    if (format === "json") execArgs.push("-json")
    else if (format === "csv") execArgs.push("-csv")
    if (all) execArgs.push("-all")
    execArgs.push(args.target)

    const result = execWithCustody(ctx.directory, "exiftool", { target: args.target, format, all }, "exiftool", execArgs)

    if (result.exitCode !== 0) {
      return {
        output: `Error running exiftool:\n${result.stderr}`,
        title: "ExifTool Error",
      }
    }

    let parsed: Record<string, unknown> = {}
    try {
      if (format === "json") {
        const arr = JSON.parse(result.stdout)
        parsed = arr[0] || {}
      }
    } catch {
      parsed = { raw: result.stdout }
    }

    const interesting = [
      "FileName",
      "FileSize",
      "FileType",
      "MIMEType",
      "CreateDate",
      "ModifyDate",
      "AccessDate",
      "FilePermissions",
      "GPSLatitude",
      "GPSLongitude",
      "Make",
      "Model",
      "Software",
      "Artist",
      "Copyright",
    ]

    const highlights = interesting
      .filter((key) => parsed[key] !== undefined)
      .map((key) => `${key}: ${parsed[key]}`)

    return {
      title: `ExifTool: ${args.target.split(/[\\/]/).pop()}`,
      output: [
        "=== File Metadata ===",
        ...highlights,
        "",
        "=== Full Metadata ===",
        result.stdout,
      ].join("\n"),
      metadata: {
        target: args.target,
        format,
        parsed,
      },
    }
  },
})
