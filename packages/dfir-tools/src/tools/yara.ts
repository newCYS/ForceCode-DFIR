import { tool } from "@opencode-ai/plugin"
import { execWithCustody, requireCapability, assertEvidenceWithinLimits } from "../lib/exec"
import { existsSync, readFileSync, writeFileSync, unlinkSync } from "fs"
import { join } from "path"

export const yaraScan = tool({
  description:
    "Scan files or directories using YARA rules for malware detection and classification. Supports both built-in and custom rule files.",
  args: {
    target: tool.schema.string().describe("Path to file or directory to scan"),
    rules: tool.schema.string().describe("Path to YARA rule file or directory of rules"),
    tags: tool.schema.string().optional().describe("Filter by tag (e.g., malware, trojan, ransomware)"),
    limit: tool.schema.number().optional().describe("Maximum number of matches to return (default: 100"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.target)) {
      return { output: `Error: Target not found: ${args.target}`, title: "Target Not Found" }
    }

    if (!existsSync(args.rules)) {
      return { output: `Error: Rules file not found: ${args.rules}`, title: "Rules Not Found" }
    }
    assertEvidenceWithinLimits(args.target)

    const tags = args.tags ? ["-t", args.tags] : []
    const limit = args.limit || 100

    const result = execWithCustody(ctx.directory, "yara", { target: args.target, rules: args.rules, tags: args.tags, limit }, "yara", [
      "-r",
      ...tags,
      args.rules,
      args.target,
    ])

    const matches = result.stdout.split("\n").filter((l) => l.trim())
    const truncated = matches.slice(0, limit)

    const output = [
      `Target: ${args.target}`,
      `Rules: ${args.rules}`,
      `Matches found: ${matches.length}`,
      "",
      "=== YARA Matches ===",
      ...truncated,
      matches.length > limit ? `\n... (${matches.length - limit} more matches truncated)` : "",
    ].join("\n")

    return {
      title: `YARA: ${matches.length} matches`,
      output,
      metadata: {
        target: args.target,
        rules: args.rules,
        matchCount: matches.length,
        matches: truncated,
      },
    }
  },
})

export const yaraCreateRule = tool({
  description:
    "Generate a YARA rule from suspicious patterns found in a file. Uses AI to analyze strings and create appropriate detection patterns.",
  args: {
    target: tool.schema.string().describe("Path to the suspicious file to create a rule for"),
    name: tool.schema.string().optional().describe("Name for the rule (default: auto-generated)"),
    description: tool.schema.string().optional().describe("Description of what the rule detects"),
  },
  async execute(args, ctx) {
    if (!existsSync(args.target)) {
      return { output: `Error: File not found: ${args.target}`, title: "File Not Found" }
    }
    assertEvidenceWithinLimits(args.target)

    const stringsResult = execWithCustody(ctx.directory, "strings", { target: args.target, minLength: 6 }, "strings", [
      "-n",
      "6",
      args.target,
    ])

    const ruleName = args.name || `rule_${Date.now()}`
    const description = args.description || `Auto-generated rule for ${args.target}`

    const suspiciousStrings = stringsResult.stdout
      .split("\n")
      .filter((s) => s.trim())
      .slice(0, 50)

    const rule = [
      `rule ${ruleName} {`,
      `    meta:`,
      `        description = "${description}"`,
      `        author = "ForceCode DFIR"`,
      `        date = "${new Date().toISOString().split("T")[0]}"`,
      `        reference = "Auto-generated from ${args.target}"`,
      ``,
      `    strings:`,
      ...suspiciousStrings.map((s, i) => `        $s${i} = "${s}" ascii wide`),
      ``,
      `    condition:`,
      `        3 of ($s*)`,
      `}`,
    ].join("\n")

    return {
      title: `YARA Rule: ${ruleName}`,
      output: [
        "=== Generated YARA Rule ===",
        "",
        rule,
        "",
        "=== Source Strings (first 50) ===",
        ...suspiciousStrings.slice(0, 20),
      ].join("\n"),
      metadata: {
        ruleName,
        rule,
        sourceStrings: suspiciousStrings,
      },
    }
  },
})

export const yaraValidateRule = tool({
  description:
    "Validate a YARA rule by attempting to compile it. Reports syntax errors and warnings. " +
    "Use this after generating a rule with yara_create_rule to confirm it's valid before saving.",
  args: {
    rule: tool.schema
      .string()
      .describe("YARA rule content to validate"),
    ruleName: tool.schema
      .string()
      .optional()
      .describe("Name for the rule file (for temp file creation)"),
  },
  async execute(args, ctx) {
    requireCapability("yarac")

    const ruleName = args.ruleName || `validate-${Date.now()}`
    const tmpDir = join(ctx.directory, "work")
    const rulePath = join(tmpDir, `${ruleName}.yar`)
    const compiledPath = join(tmpDir, `${ruleName}.yc`)

    writeFileSync(rulePath, args.rule)

    try {
      const result = execWithCustody(
        ctx.directory,
        "yara_validate",
        { ruleName, ruleLength: args.rule.length },
        "yarac",
        [rulePath, compiledPath]
      )

      const isValid = result.exitCode === 0 && !result.stderr
      const output = isValid
        ? `Rule "${ruleName}" is valid. Compiled successfully.`
        : `Rule "${ruleName}" has errors:\n${result.stderr || result.stdout}`

      try { unlinkSync(compiledPath) } catch {}

      return {
        title: isValid ? `YARA Rule Valid: ${ruleName}` : `YARA Rule Invalid: ${ruleName}`,
        output,
        metadata: {
          valid: isValid,
          ruleName,
          errors: isValid ? [] : [result.stderr || result.stdout],
        },
      }
    } catch (error: any) {
      try { unlinkSync(rulePath) } catch {}
      return {
        output: `Error validating YARA rule: ${error.message}`,
        title: "YARA Validation Error",
      }
    }
  },
})
