import { tool } from "@opencode-ai/plugin"
import { runAndLog, requireCapability, checkCapability, assertEvidenceWithinLimits } from "../../lib/exec"
import { existsSync } from "fs"

const MOBILE_MODES = ["manifest", "permissions", "certificate", "smali-list", "all"] as const

export const Mobile = tool({
  description:
    "Static analysis of Android APKs using apktool and androguard. Extracts manifest, permissions, " +
    "certificate info, and decompiled smali/dex metadata. STATIC ONLY — no adb install or live device execution.",
  args: {
    apkPath: tool.schema
      .string()
      .describe("Absolute path to the APK file"),
    mode: tool.schema
      .enum([...MOBILE_MODES])
      .describe(`Analysis mode: ${MOBILE_MODES.join(", ")}`),
    timeout: tool.schema
      .number()
      .optional()
      .describe("Analysis timeout in milliseconds (default: 120000)"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.apkPath)) {
      return { output: `Error: APK not found: ${args.apkPath}`, title: "APK Not Found" }
    }
    assertEvidenceWithinLimits(args.apkPath)

    await ctx.ask({
      permission: "mobile",
      patterns: [args.apkPath],
      always: [],
      metadata: { tool: "mobile", apkPath: args.apkPath, mode: args.mode },
    })

    const analysisTimeout = Math.min(Math.max(1000, args.timeout || 120_000), 600_000)
    const outputs: string[] = []

    if (args.mode === "manifest" || args.mode === "all") {
      if (checkCapability("apktool")) {
        const result = await runAndLog({
          tool: "mobile",
          command: ["apktool", "d", "-f", "-s", args.apkPath, "-o", `/tmp/apktool-${Date.now()}`],
          ctx,
          timeout: analysisTimeout,
          metadata: { mode: "manifest", apkPath: args.apkPath },
        })
        outputs.push(`=== Manifest (apktool) ===\n${result.stdout}`)
      }
    }

    if (args.mode === "permissions" || args.mode === "all") {
      if (checkCapability("androguard")) {
        const result = await runAndLog({
          tool: "mobile",
          command: ["androguard", "dump", "permissions", args.apkPath],
          ctx,
          timeout: analysisTimeout,
          metadata: { mode: "permissions", apkPath: args.apkPath },
        })
        outputs.push(`=== Permissions (androguard) ===\n${result.stdout}`)
      }
    }

    if (args.mode === "certificate" || args.mode === "all") {
      if (checkCapability("androguard")) {
        const result = await runAndLog({
          tool: "mobile",
          command: ["androguard", "dump", "certificate", args.apkPath],
          ctx,
          timeout: analysisTimeout,
          metadata: { mode: "certificate", apkPath: args.apkPath },
        })
        outputs.push(`=== Certificate (androguard) ===\n${result.stdout}`)
      }
    }

    if (args.mode === "smali-list" || args.mode === "all") {
      if (checkCapability("apktool")) {
        const result = await runAndLog({
          tool: "mobile",
          command: ["apktool", "d", "-f", args.apkPath, "-o", `/tmp/apktool-smali-${Date.now()}`],
          ctx,
          timeout: analysisTimeout,
          metadata: { mode: "smali-list", apkPath: args.apkPath },
        })
        outputs.push(`=== Smali Decompilation ===\n${result.stdout}`)
      }
    }

    if (outputs.length === 0) {
      const missing = []
      if (!checkCapability("apktool")) missing.push("apktool")
      if (!checkCapability("androguard")) missing.push("androguard")
      return {
        output: `Error: Required tools not installed: ${missing.join(", ")}. ` +
          `Run 'apt install ${missing.join(" ")}' to install.`,
        title: "Mobile Analysis Error",
      }
    }

    return {
      title: `mobile ${args.mode}: ${args.apkPath.split(/[\\/]/).pop()}`,
      output: outputs.join("\n\n"),
      metadata: {
        mode: args.mode,
        apkPath: args.apkPath,
      },
    }
  },
})
