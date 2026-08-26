import { tool } from "@opencode-ai/plugin"
import { runAndLog, requireCapability } from "../../lib/exec"
import { existsSync, mkdirSync, writeFileSync } from "fs"
import { join } from "path"

const ANALYSIS_MODES = ["functions", "strings", "imports", "exports", "all"] as const

const GHIDRA_SCRIPT = `
import json
import os
import ghidra.app.script.GhidraScript
from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.symbol import SymbolType

mode = os.environ.get("FC_GHIDRA_MODE", "all")

results = {}
currentProgram = getCurrentProgram()
fm = currentProgram.getFunctionManager()
memory = currentProgram.getMemory()

if mode in ("functions", "all"):
    funcs = []
    for func in fm.getFunctions(True):
        funcs.append({
            "name": func.getName(),
            "entry": str(func.getEntryPoint()),
            "size": func.getBody().getNumAddresses(),
            "callingConvention": str(func.getCallingConventionName()),
            "isThunk": func.isThunk(),
        })
    results["functions"] = funcs

if mode in ("strings", "all"):
    strings = []
    listing = currentProgram.getListing()
    for s in currentProgram.getMemory().getInitializedDataIterator():
        if s.hasStringValue():
            strings.append({
                "address": str(s.getAddress()),
                "value": s.getDefaultValueRepresentation(),
                "length": s.getLength(),
            })
    results["strings"] = strings[:5000]

if mode in ("imports", "all"):
    imps = []
    st = currentProgram.getSymbolTable()
    for sym in st.getExternalSymbols():
        imps.append({
            "name": sym.getName(),
            "library": str(sym.getParentNamespace()),
            "address": str(sym.getAddress()),
        })
    results["imports"] = imps

if mode in ("exports", "all"):
    exps = []
    st = currentProgram.getSymbolTable()
    for sym in st.getAllSymbols(True):
        if sym.isExternalEntryPoint():
            exps.append({
                "name": sym.getName(),
                "address": str(sym.getAddress()),
            })
    results["exports"] = exps

print("GHIDRA_JSON_OUTPUT_START")
print(json.dumps(results, indent=2))
print("GHIDRA_JSON_OUTPUT_END")
`

export const Ghidra = tool({
  description:
    "Run Ghidra headless analysis on a binary. Extracts functions, strings, imports, and exports " +
    "as structured JSON. This is a read-only analysis tool — no binary patching. " +
    "Requires Ghidra installed with analyzeHeadless on PATH.",
  args: {
    binary: tool.schema
      .string()
      .describe("Absolute path to the binary to analyze"),
    mode: tool.schema
      .enum([...ANALYSIS_MODES])
      .describe(`Analysis mode: ${ANALYSIS_MODES.join(", ")}`),
    timeout: tool.schema
      .number()
      .optional()
      .describe("Analysis timeout in milliseconds (default: 300000)"),
  },
  async execute(args, ctx) {
    requireCapability("analyzeHeadless")

    if (!existsSync(args.binary)) {
      return {
        output: `Error: Binary not found: ${args.binary}`,
        title: "Ghidra Error",
      }
    }

    await ctx.ask({
      permission: "ghidra",
      patterns: [args.binary],
      always: [],
      metadata: { tool: "ghidra", binary: args.binary, mode: args.mode },
    })

    const outputDir = join(ctx.directory, "work", `ghidra-${Date.now()}`)
    mkdirSync(outputDir, { recursive: true })

    const projectName = `fcdfir-${Date.now()}`
    const projectDir = join(outputDir, "ghidra-project")
    mkdirSync(projectDir, { recursive: true })

    const scriptPath = join(outputDir, "analysis.py")
    writeFileSync(scriptPath, GHIDRA_SCRIPT)

    const cmd = [
      "analyzeHeadless",
      projectDir,
      projectName,
      "-import", args.binary,
      "-postScript", scriptPath,
      "-deleteProject",
      "-scriptPath", outputDir,
    ]

    const result = await runAndLog({
      tool: "ghidra",
      command: cmd,
      ctx,
      timeout: 300_000,
      metadata: { binary: args.binary, mode: args.mode },
      env: { FC_GHIDRA_MODE: args.mode },
    })

    const jsonOutput = parseGhidraOutput(result.stdout)

    return {
      title: `ghidra ${args.mode}: ${args.binary.split(/[\\/]/).pop()}`,
      output: jsonOutput || result.stdout,
      metadata: {
        mode: args.mode,
        exitCode: result.exitCode,
      },
    }
  },
})

function parseGhidraOutput(stdout: string): string | null {
  const startMarker = "GHIDRA_JSON_OUTPUT_START"
  const endMarker = "GHIDRA_JSON_OUTPUT_END"
  const startIdx = stdout.indexOf(startMarker)
  const endIdx = stdout.indexOf(endMarker)
  if (startIdx === -1 || endIdx === -1) return null
  return stdout.substring(startIdx + startMarker.length, endIdx).trim()
}
