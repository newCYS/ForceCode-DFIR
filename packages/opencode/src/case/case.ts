import { Context, Effect, Layer, Schema } from "effect"
import { LayerNode } from "@opencode-ai/core/effect/layer-node"
import { serviceUse } from "@opencode-ai/core/effect/service-use"
import { createHash } from "crypto"
import { existsSync, mkdirSync, readFileSync, writeFileSync, appendFileSync, copyFileSync, statSync } from "fs"
import { join, basename } from "path"

export const CaseInfo = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  createdAt: Schema.String,
  rootDir: Schema.String,
})
export type CaseInfo = Schema.Schema.Type<typeof CaseInfo>

export const CustodyEntry = Schema.Struct({
  timestamp: Schema.String,
  tool: Schema.String,
  args: Schema.Record(Schema.String, Schema.Unknown),
  inputHash: Schema.optional(Schema.String),
  outputHash: Schema.optional(Schema.String),
  operator: Schema.String,
  previousHash: Schema.String,
  hash: Schema.String,
})
export type CustodyEntry = Schema.Schema.Type<typeof CustodyEntry>

export interface Interface {
  readonly create: (name: string) => Effect.Effect<CaseInfo>
  readonly get: (caseId: string) => Effect.Effect<CaseInfo>
  readonly list: () => Effect.Effect<CaseInfo[]>
  readonly addEvidence: (caseId: string, filePath: string) => Effect.Effect<{ hash: string; destPath: string }>
  readonly logAction: (
    caseId: string,
    entry: Omit<CustodyEntry, "previousHash" | "hash">
  ) => Effect.Effect<CustodyEntry>
  readonly getTimeline: (caseId: string) => Effect.Effect<CustodyEntry[]>
  readonly computeHash: (data: string) => string
}

export class Service extends Context.Service<Service, Interface>()("@opencode/Case") {}

export const use = serviceUse(Service)

function computeHash(data: string): string {
  return createHash("sha256").update(data).digest("hex")
}

function computeFileHash(filePath: string): string {
  const content = readFileSync(filePath)
  return createHash("sha256").update(content).digest("hex")
}

function getCaseRoot(): string {
  const home = process.env.HOME || process.env.USERPROFILE || "."
  return join(home, ".forcecode", "cases")
}

function getCustodyPath(caseDir: string): string {
  return join(caseDir, "custody.jsonl")
}

function getPreviousHash(caseDir: string): string {
  const logPath = getCustodyPath(caseDir)
  if (!existsSync(logPath)) return "0".repeat(64)
  const content = readFileSync(logPath, "utf-8").trim()
  if (!content) return "0".repeat(64)
  const lines = content.split("\n")
  const lastLine = lines[lines.length - 1]
  try {
    const entry = JSON.parse(lastLine)
    return entry.hash || "0".repeat(64)
  } catch {
    return "0".repeat(64)
  }
}

const layer = Layer.effect(
  Service,
  Effect.gen(function* () {
    const create = Effect.fn("Case.create")(function* (name: string) {
      const root = getCaseRoot()
      const date = new Date().toISOString().split("T")[0]
      const caseId = `CASE-${date}-${Date.now()}`
      const caseDir = join(root, caseId)

      if (!existsSync(root)) {
        mkdirSync(root, { recursive: true })
      }

      mkdirSync(caseDir, { recursive: true })
      mkdirSync(join(caseDir, "original"), { recursive: true })
      mkdirSync(join(caseDir, "extracted"), { recursive: true })
      mkdirSync(join(caseDir, "work"), { recursive: true })
      mkdirSync(join(caseDir, "reports"), { recursive: true })

      const info: CaseInfo = {
        id: caseId,
        name,
        createdAt: new Date().toISOString(),
        rootDir: caseDir,
      }

      writeFileSync(join(caseDir, "case.json"), JSON.stringify(info, null, 2))
      writeFileSync(join(caseDir, "notes.md"), `# ${name}\n\nInvestigation notes.\n`)

      return info
    })

    const get = Effect.fn("Case.get")(function* (caseId: string) {
      const root = getCaseRoot()
      const caseDir = join(root, caseId)
      const caseFile = join(caseDir, "case.json")

      if (!existsSync(caseFile)) {
        return yield* Effect.fail(new Error(`Case not found: ${caseId}`))
      }

      const content = readFileSync(caseFile, "utf-8")
      return JSON.parse(content) as CaseInfo
    })

    const list = Effect.fn("Case.list")(function* () {
      const root = getCaseRoot()
      if (!existsSync(root)) return []

      const { readdirSync } = require("fs")
      const dirs = readdirSync(root).filter((d: string) => d.startsWith("CASE-"))
      const cases: CaseInfo[] = []

      for (const dir of dirs) {
        const caseFile = join(root, dir, "case.json")
        if (existsSync(caseFile)) {
          const content = readFileSync(caseFile, "utf-8")
          cases.push(JSON.parse(content))
        }
      }

      return cases
    })

    const addEvidence = Effect.fn("Case.addEvidence")(function* (
      caseId: string,
      filePath: string
    ) {
      if (!existsSync(filePath)) {
        return yield* Effect.fail(new Error(`Evidence file not found: ${filePath}`))
      }

      const root = getCaseRoot()
      const caseDir = join(root, caseId)
      const destPath = join(caseDir, "original", basename(filePath))

      const hash = computeFileHash(filePath)
      copyFileSync(filePath, destPath)

      const hashDest = computeFileHash(destPath)
      if (hash !== hashDest) {
        return yield* Effect.fail(new Error("Evidence copy verification failed: hash mismatch"))
      }

      yield* logAction(caseId, {
        timestamp: new Date().toISOString(),
        tool: "evidence.add",
        args: { source: filePath, destination: destPath },
        inputHash: hash,
        outputHash: hash,
        operator: process.env.USER || "unknown",
      })

      return { hash, destPath }
    })

    const logAction = Effect.fn("Case.logAction")(function* (
      caseId: string,
      entry: Omit<CustodyEntry, "previousHash" | "hash">
    ) {
      const root = getCaseRoot()
      const caseDir = join(root, caseId)
      const logPath = getCustodyPath(caseDir)

      if (!existsSync(caseDir)) {
        return yield* Effect.fail(new Error(`Case not found: ${caseId}`))
      }

      const previousHash = getPreviousHash(caseDir)

      const fullEntry: CustodyEntry = {
        ...entry,
        previousHash,
        hash: "",
      }

      const contentToHash = JSON.stringify({
        ...fullEntry,
        hash: undefined,
      })
      fullEntry.hash = computeHash(contentToHash)

      appendFileSync(logPath, JSON.stringify(fullEntry) + "\n")

      return fullEntry
    })

    const getTimeline = Effect.fn("Case.getTimeline")(function* (caseId: string) {
      const root = getCaseRoot()
      const caseDir = join(root, caseId)
      const logPath = getCustodyPath(caseDir)

      if (!existsSync(logPath)) return []

      const content = readFileSync(logPath, "utf-8").trim()
      if (!content) return []

      return content.split("\n").map((line) => JSON.parse(line) as CustodyEntry)
    })

    return Service.of({
      create,
      get,
      list,
      addEvidence,
      logAction,
      getTimeline,
      computeHash,
    })
  })
)

export const node = LayerNode.make({
  service: Service,
  layer,
  deps: [],
})

export * as Case from "./case"
