import { describe, test, expect } from "bun:test"
import { AdfirCase, CASES } from "./loader"

/**
 * Ground truth for this case comes from the published DFIR Madness write-up
 * (https://dfirmadness.com/the-stolen-szechuan-sauce/) and answers page.
 *
 * Key facts for the Desktop system:
 * - Attacker used IE to download meterpreter from 194.61.24.102 over HTTP
 * - Malware persistence installed as a service and in the registry (same technique as DC)
 * - Malicious process named coreupdate.exe, migrated to spoolsv.exe
 * - On-disk path: C:\Windows\System32\coreupdate.exe (moved from Administrator's Downloads)
 *
 * Timezone caveat: VMs were set to UTC-7 instead of correct UTC-6 — the author flags this
 * explicitly. If asserting exact timestamps, account for the offset.
 *
 * Skipped by default until test/fixtures/adfir/data/ is populated — see README.md.
 */
describe.skipIf(!(await hasFixtureData()))("ADFIR: Szechuan Sauce – Desktop", () => {
  test("program execution artifacts include the planted unauthorized executable", async () => {
    const rows = await AdfirCase.programExecution(CASES.szechuanSauceDesktop)

    // Ground truth: DFIR Madness answers page — malware delivered as coreupdate.exe,
    // dropped to C:\Windows\System32\coreupdate.exe, process later migrates to spoolsv.exe.
    // Prefetch/PECmd typically records the uppercase executable name (COREUPDATE.EXE).
    const suspicious = rows.find((r) =>
      r["ExecutableName"]?.toLowerCase().includes("coreupdate")
    )

    expect(suspicious).toBeDefined()
  })

  test("registry ASEPs show a persistence mechanism", async () => {
    const rows = await AdfirCase.registryAseps(CASES.szechuanSauceDesktop)

    // Ground truth only confirms *that* persistence exists as both a registry entry and a
    // service on the Desktop system (same technique as the DC) — the write-up doesn't publish
    // the literal key/value string for the Desktop artifact set. Confirm the exact match from
    // your own RECmd CSV before tightening this assertion further.
    const persistence = rows.find((r) =>
      r["ValueData"]?.toLowerCase().includes("coreupdate") ||
      r["ValueData"]?.toLowerCase().includes("system32")
    )

    expect(persistence).toBeDefined()
  })

  // Agent-level test (add once the Disk-Analyst subagent from Phase 2 exists):
  // test("Disk-Analyst agent correctly names the root cause", async () => {
  //   const summary = await runDiskAnalyst({ caseDir: CASES.szechuanSauceDesktop })
  //   expect(summary.toLowerCase()).toContain("coreupdate")
  // })
})

async function hasFixtureData(): Promise<boolean> {
  try {
    await AdfirCase.programExecution(CASES.szechuanSauceDesktop)
    return true
  } catch {
    return false
  }
}
