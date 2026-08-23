import fs from "fs/promises"
import path from "path"

const DATA_ROOT = path.join(import.meta.dir, "data")

/**
 * Minimal CSV parser sufficient for the EZ-Tools-style exports in the ADFIR dataset (comma
 * delimited, quoted fields, header row). Swap for a real CSV lib if the repo already depends on
 * one (e.g. papaparse is already an allowed dependency per the frontend/artifact stack, but for a
 * Node-side test loader a tiny hand-rolled parser avoids pulling in an extra runtime dep).
 */
function parseCsv(text: string): Record<string, string>[] {
  const lines = text.split(/\r?\n/).filter((l) => l.length > 0)
  if (lines.length === 0) return []
  const headers = splitCsvLine(lines[0])
  return lines.slice(1).map((line) => {
    const cells = splitCsvLine(line)
    const row: Record<string, string> = {}
    headers.forEach((h, i) => (row[h] = cells[i] ?? ""))
    return row
  })
}

function splitCsvLine(line: string): string[] {
  const out: string[] = []
  let cur = ""
  let inQuotes = false
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (c === '"') {
      inQuotes = !inQuotes
    } else if (c === "," && !inQuotes) {
      out.push(cur)
      cur = ""
    } else {
      cur += c
    }
  }
  out.push(cur)
  return out
}

async function loadCsv(caseDir: string, relPath: string): Promise<Record<string, string>[]> {
  const full = path.join(DATA_ROOT, caseDir, relPath)
  const text = await fs.readFile(full, "utf-8")
  return parseCsv(text)
}

export const AdfirCase = {
  /** Program execution artifacts (Prefetch, Amcache, AppCompatCache) — who ran, when, how often. */
  async programExecution(caseDir: string) {
    return loadCsv(caseDir, "ProgramExecution/PECmd_Output.csv")
  },
  /** Registry auto-start extensibility points — persistence mechanisms. */
  async registryAseps(caseDir: string) {
    return loadCsv(caseDir, "Registry/RECmd_Batch_RegistryASEPs_Output.csv")
  },
  /** Parsed Windows event logs. */
  async eventLogs(caseDir: string) {
    return loadCsv(caseDir, "EventLogs/EvtxECmd_Output.csv")
  },
  /** LNK / jump-list based file-folder access history. */
  async fileFolderAccess(caseDir: string) {
    return loadCsv(caseDir, "FileFolderAccess/LECmd_Output.csv")
  },
}

export const CASES = {
  szechuanSauceDesktop: "szechuan-sauce-desktop",
  szechuanSauceDc: "szechuan-sauce-dc",
  nistDataLeakage: "nist-data-leakage",
  magnetCtf2019: "magnet-ctf-2019",
  magnetCtf2022: "magnet-ctf-2022",
} as const
