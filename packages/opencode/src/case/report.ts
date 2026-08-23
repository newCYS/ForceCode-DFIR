import { existsSync, readFileSync, mkdirSync, writeFileSync } from "fs"
import { join } from "path"
import { createHash } from "crypto"

export interface CustodyEntry {
  timestamp: string
  tool: string
  args: Record<string, unknown>
  inputHash?: string
  outputHash?: string
  operator: string
  previousHash: string
  hash: string
}

export interface TimelineEvent {
  timestamp: string
  tool: string
  action: string
  details: Record<string, unknown>
  operator: string
}

export interface ReportData {
  caseName: string
  caseId: string
  generatedAt: string
  timeline: TimelineEvent[]
  custodyVerification: {
    valid: boolean
    totalEntries: number
    brokenAt?: number
    error?: string
  }
  findings: Finding[]
}

export interface Finding {
  category: string
  severity: "critical" | "high" | "medium" | "low" | "info"
  description: string
  evidence: string[]
  tool: string
  timestamp: string
}

export function buildTimeline(caseDir: string): TimelineEvent[] {
  const logPath = join(caseDir, "custody.jsonl")
  if (!existsSync(logPath)) return []

  const content = readFileSync(logPath, "utf-8").trim()
  if (!content) return []

  const lines = content.split("\n")
  const events: TimelineEvent[] = []

  for (const line of lines) {
    try {
      const entry: CustodyEntry = JSON.parse(line)
      events.push({
        timestamp: entry.timestamp,
        tool: entry.tool,
        action: formatAction(entry),
        details: entry.args,
        operator: entry.operator,
      })
    } catch {
      continue
    }
  }

  return events
}

function formatAction(entry: CustodyEntry): string {
  const tool = entry.tool
  const args = entry.args

  switch (tool) {
    case "evidence.add":
      return `Added evidence: ${args.source}`
    case "file_identify":
      return `Identified file type: ${args.path}`
    case "strings_extract":
      return `Extracted strings from: ${args.path}`
    case "exiftool":
      return `Extracted metadata from: ${args.path}`
    case "hash_file":
      return `Hashed file: ${args.path}`
    case "yara_scan":
      return `YARA scan on: ${args.path}`
    case "volatility3":
      return `Volatility3 plugin: ${args.plugin}`
    case "sleuthkit":
      return `SleuthKit command: ${args.command}`
    case "tshark":
      return `TShark analysis on: ${args.pcap}`
    case "sandbox_execute":
      return `Sandbox execution: ${args.samplePath}`
    case "ghidra":
      return `Ghidra analysis (${args.mode}): ${args.binary}`
    case "radare2":
      return `Radare2 analysis (${args.mode}): ${args.binary}`
    case "gdb_batch":
      return `GDB inspection (${args.mode}): pid ${args.pid}`
    case "vt_hash_lookup":
      return `VirusTotal lookup: ${args.hash}`
    default:
      return `${tool}: ${JSON.stringify(args)}`
  }
}

export function verifyCustodyChain(caseDir: string): {
  valid: boolean
  totalEntries: number
  brokenAt?: number
  error?: string
} {
  const logPath = join(caseDir, "custody.jsonl")
  if (!existsSync(logPath)) {
    return { valid: true, totalEntries: 0 }
  }

  const content = readFileSync(logPath, "utf-8").trim()
  if (!content) {
    return { valid: true, totalEntries: 0 }
  }

  const lines = content.split("\n")
  const entries: Array<{ hash: string; previousHash: string }> = []

  for (let i = 0; i < lines.length; i++) {
    try {
      const entry = JSON.parse(lines[i])
      entries.push({
        hash: entry.hash,
        previousHash: entry.previousHash,
      })
    } catch {
      return {
        valid: false,
        totalEntries: lines.length,
        brokenAt: i,
        error: `Invalid JSON at line ${i + 1}`,
      }
    }
  }

  for (let i = 1; i < entries.length; i++) {
    if (entries[i].previousHash !== entries[i - 1].hash) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAt: i,
        error: `Chain broken at entry ${i + 1}: expected previousHash=${entries[i - 1].hash}, got ${entries[i].previousHash}`,
      }
    }
  }

  return { valid: true, totalEntries: entries.length }
}

function extractFindings(timeline: TimelineEvent[]): Finding[] {
  const findings: Finding[] = []

  for (const event of timeline) {
    if (event.tool === "yara_scan" && event.details.matches) {
      const matches = event.details.matches as string[]
      for (const match of matches) {
        findings.push({
          category: "Malware Detection",
          severity: "critical",
          description: `YARA rule matched: ${match}`,
          evidence: [JSON.stringify(event.details)],
          tool: event.tool,
          timestamp: event.timestamp,
        })
      }
    }

    if (event.tool === "sandbox_execute" && event.details.exitCode === 0) {
      findings.push({
        category: "Dynamic Analysis",
        severity: "high",
        description: `Sample executed successfully in sandbox`,
        evidence: [JSON.stringify(event.details)],
        tool: event.tool,
        timestamp: event.timestamp,
      })
    }

    if (event.tool === "vt_hash_lookup" && event.details.malicious) {
      findings.push({
        category: "Threat Intelligence",
        severity: "critical",
        description: `Hash flagged as malicious by ${event.details.malicious} engines`,
        evidence: [JSON.stringify(event.details)],
        tool: event.tool,
        timestamp: event.timestamp,
      })
    }

    if (event.tool === "ghidra" || event.tool === "radare2") {
      if (event.details.mode === "functions" || event.details.mode === "all") {
        findings.push({
          category: "Reverse Engineering",
          severity: "info",
          description: `Static analysis completed: ${event.tool} ${event.details.mode}`,
          evidence: [JSON.stringify(event.details)],
          tool: event.tool,
          timestamp: event.timestamp,
        })
      }
    }
  }

  return findings
}

export function renderReport(
  caseDir: string,
  format: "md" | "json" | "stix",
  caseInfo?: { name: string; id: string }
): string {
  const caseName = caseInfo?.name || "Unknown Case"
  const caseId = caseInfo?.id || "Unknown"
  const timeline = buildTimeline(caseDir)
  const custodyVerification = verifyCustodyChain(caseDir)
  const findings = extractFindings(timeline)

  const reportData: ReportData = {
    caseName,
    caseId,
    generatedAt: new Date().toISOString(),
    timeline,
    custodyVerification,
    findings,
  }

  switch (format) {
    case "md":
      return renderMarkdown(reportData)
    case "json":
      return JSON.stringify(reportData, null, 2)
    case "stix":
      return renderSTIX(reportData)
    default:
      return renderMarkdown(reportData)
  }
}

function renderMarkdown(data: ReportData): string {
  const lines: string[] = []

  lines.push(`# ForceCode DFIR Report`)
  lines.push("")
  lines.push(`## Case Information`)
  lines.push(`- **Case Name:** ${data.caseName}`)
  lines.push(`- **Case ID:** ${data.caseId}`)
  lines.push(`- **Generated:** ${data.generatedAt}`)
  lines.push("")

  lines.push(`## Chain of Custody`)
  lines.push(`- **Status:** ${data.custodyVerification.valid ? "VALID" : "BROKEN"}`)
  lines.push(`- **Total Entries:** ${data.custodyVerification.totalEntries}`)
  if (data.custodyVerification.error) {
    lines.push(`- **Error:** ${data.custodyVerification.error}`)
  }
  lines.push("")

  lines.push(`## Findings`)
  if (data.findings.length === 0) {
    lines.push("No findings recorded.")
  } else {
    for (const finding of data.findings) {
      lines.push(`### [${finding.severity.toUpperCase()}] ${finding.category}`)
      lines.push(`- **Description:** ${finding.description}`)
      lines.push(`- **Tool:** ${finding.tool}`)
      lines.push(`- **Timestamp:** ${finding.timestamp}`)
      lines.push("")
    }
  }

  lines.push(`## Timeline`)
  if (data.timeline.length === 0) {
    lines.push("No events recorded.")
  } else {
    lines.push("| Timestamp | Tool | Action | Operator |")
    lines.push("|-----------|------|--------|----------|")
    for (const event of data.timeline) {
      lines.push(`| ${event.timestamp} | ${event.tool} | ${event.action} | ${event.operator} |`)
    }
  }
  lines.push("")

  return lines.join("\n")
}

function renderSTIX(data: ReportData): string {
  const objects: object[] = []

  const identity = {
    type: "identity",
    spec_version: "2.1",
    id: `identity--${createHash("sha256").update(data.caseId).digest("hex").substring(0, 20)}`,
    name: data.caseName,
    identity_class: "organization",
  }
  objects.push(identity)

  const report = {
    type: "report",
    spec_version: "2.1",
    id: `report--${createHash("sha256").update(data.caseId + data.generatedAt).digest("hex").substring(0, 20)}`,
    name: `ForceCode DFIR Report: ${data.caseName}`,
    published: data.generatedAt,
    created_by_ref: identity.id,
    object_refs: [] as string[],
  }

  for (const finding of data.findings) {
    if (finding.category === "Threat Intelligence" || finding.category === "Malware Detection") {
      const indicator = {
        type: "indicator",
        spec_version: "2.1",
        id: `indicator--${createHash("sha256").update(finding.description + finding.timestamp).digest("hex").substring(0, 20)}`,
        name: finding.description,
        pattern: `[file:hashes.'SHA-256' = '${(finding.evidence[0] as any)?.hash || "unknown"}']`,
        pattern_type: "stix",
        valid_from: finding.timestamp,
        created_by_ref: identity.id,
      }
      objects.push(indicator)
      report.object_refs.push(indicator.id)
    }
  }

  objects.push(report)

  return JSON.stringify({
    type: "bundle",
    id: `bundle--${createHash("sha256").update(data.caseId).digest("hex").substring(0, 20)}`,
    objects,
  }, null, 2)
}

export function saveReport(
  caseDir: string,
  format: "md" | "json" | "stix",
  report: string
): string {
  const reportsDir = join(caseDir, "reports")
  if (!existsSync(reportsDir)) {
    mkdirSync(reportsDir, { recursive: true })
  }

  const timestamp = new Date().toISOString().replace(/[:.]/g, "-")
  const ext = format === "md" ? "md" : format === "json" ? "json" : "stix.json"
  const filename = `report-${timestamp}.${ext}`
  const filepath = join(reportsDir, filename)

  writeFileSync(filepath, report)
  return filepath
}
