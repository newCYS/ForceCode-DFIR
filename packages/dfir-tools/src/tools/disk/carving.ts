import { tool } from "@opencode-ai/plugin"
import { runAndLog, requireCapability, assertEvidenceWithinLimits } from "../../lib/exec"
import { existsSync } from "fs"

export const Carving = tool({
  description:
    "Signature-based file carving from a disk image or unallocated-space blob. Use only when the " +
    "filesystem structure is damaged/unavailable, or you're recovering from unallocated space — " +
    "prefer the sleuthkit tool's fls/icat when the filesystem is intact, since carving loses " +
    "filename/timestamp context.",
  args: {
    engine: tool.schema.enum(["foremost", "scalpel", "photorec"]).describe("Carving engine to use"),
    image: tool.schema.string().describe("Absolute path to the disk image or blob, must be inside the case's evidence directory"),
    outputDir: tool.schema.string().describe("Absolute path inside the case's extracted/ directory to write carved files"),
  },
  async execute(args, ctx) {
    requireCapability(args.engine)

    if (!existsSync(args.image)) {
      return { output: `Error: Image not found: ${args.image}`, title: "Image Not Found" }
    }
    assertEvidenceWithinLimits(args.image)

    await ctx.ask({
      permission: "carving",
      patterns: [args.image],
      always: [],
      metadata: { tool: args.engine },
    })

    const cmd = buildCommand(args.engine, args.image, args.outputDir)

    const result = await runAndLog({
      tool: `carving:${args.engine}`,
      command: cmd,
      ctx,
      timeout: 600_000,
      metadata: { image: args.image, outputDir: args.outputDir },
    })

    return {
      title: `${args.engine} carve: ${args.image}`,
      output: result.stdout,
      metadata: { engine: args.engine, outputDir: args.outputDir, exitCode: result.exitCode },
    }
  },
})

function buildCommand(engine: "foremost" | "scalpel" | "photorec", image: string, outputDir: string): string[] {
  switch (engine) {
    case "foremost":
      return ["foremost", "-i", image, "-o", outputDir]
    case "scalpel":
      return ["scalpel", image, "-o", outputDir]
    case "photorec":
      return ["photorec", "/log", "/d", outputDir, "/cmd", image, "wholespace", "search"]
  }
}
