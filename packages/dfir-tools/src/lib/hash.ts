import { createHash } from "crypto"
import { readFileSync, existsSync } from "fs"

export type HashAlgorithm = "sha256" | "sha1" | "md5"

export function hashFile(filePath: string, algorithm: HashAlgorithm = "sha256"): string {
  if (!existsSync(filePath)) {
    throw new Error(`File not found: ${filePath}`)
  }

  const content = readFileSync(filePath)
  return createHash(algorithm).update(content).digest("hex")
}

export function hashString(data: string, algorithm: HashAlgorithm = "sha256"): string {
  return createHash(algorithm).update(data).digest("hex")
}

export function hashBuffer(buffer: Buffer, algorithm: HashAlgorithm = "sha256"): string {
  return createHash(algorithm).update(buffer).digest("hex")
}

export function multiHash(filePath: string): Record<HashAlgorithm, string> {
  return {
    sha256: hashFile(filePath, "sha256"),
    sha1: hashFile(filePath, "sha1"),
    md5: hashFile(filePath, "md5"),
  }
}
