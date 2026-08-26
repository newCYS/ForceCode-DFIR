import { tool } from "@opencode-ai/plugin"
import { runAndLog, requireCapability, assertEvidenceWithinLimits } from "../../lib/exec"
import { existsSync } from "fs"

const COMMANDS = ["mmls", "fls", "fsstat", "icat", "blkls"] as const
type Command = (typeof COMMANDS)[number]

export const Sleuthkit = tool({
  description:
    "Run a Sleuth Kit command against a disk/partition image (.E01/.dd/.img/.raw). Always run mmls " +
    "first on a new image to establish the partition layout before fls/icat/blkls, which need an " +
    "offset or inode.",
  args: {
    command: tool.schema.enum(COMMANDS).describe("mmls=partition layout, fls=list files (use -r -d for deleted), fsstat=filesystem metadata, icat=extract by inode, blkls=extract unallocated blocks"),
    image: tool.schema.string().describe("Absolute path to the disk image, must be inside the case's evidence directory"),
    offset: tool.schema.number().optional().describe("Sector offset from mmls output, required for fls/fsstat/icat/blkls once a partition is chosen"),
    inode: tool.schema.string().optional().describe("Inode number, required for icat"),
    args: tool.schema.array(tool.schema.string()).optional().describe("Extra flags, e.g. ['-r', '-d'] for fls to include deleted entries"),
  },
  async execute(args, ctx) {
    requireCapability(args.command)

    if (!existsSync(args.image)) {
      return { output: `Error: Disk image not found: ${args.image}`, title: "Image Not Found" }
    }
    assertEvidenceWithinLimits(args.image)

    await ctx.ask({
      permission: "sleuthkit",
      patterns: [args.image],
      always: [],
      metadata: { tool: "sleuthkit", command: args.command },
    })

    const cmd = buildCommand(args)

    const result = await runAndLog({
      tool: `sleuthkit:${args.command}`,
      command: cmd,
      ctx,
      timeout: 600_000,
      metadata: { image: args.image, offset: args.offset, inode: args.inode },
    })

    return {
      title: `${args.command} ${args.image}`,
      output: result.stdout,
      metadata: { command: args.command, exitCode: result.exitCode },
    }
  },
})

function buildCommand(args: {
  command: Command
  image: string
  offset?: number
  inode?: string
  args?: string[]
}): string[] {
  const extra = args.args ?? []
  switch (args.command) {
    case "mmls":
      return ["mmls", ...extra, args.image]
    case "fls":
      if (args.offset === undefined) throw new Error("fls requires 'offset' from a prior mmls run")
      return ["fls", "-o", String(args.offset), ...extra, args.image]
    case "fsstat":
      if (args.offset === undefined) throw new Error("fsstat requires 'offset' from a prior mmls run")
      return ["fsstat", "-o", String(args.offset), ...extra, args.image]
    case "icat":
      if (args.offset === undefined || !args.inode) throw new Error("icat requires both 'offset' and 'inode'")
      return ["icat", "-o", String(args.offset), ...extra, args.image, args.inode]
    case "blkls":
      if (args.offset === undefined) throw new Error("blkls requires 'offset' from a prior mmls run")
      return ["blkls", "-o", String(args.offset), ...extra, args.image]
  }
}
