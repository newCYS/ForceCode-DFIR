# ADFIR golden-test fixtures

Drop this folder at `test/fixtures/adfir/` in the main repo (alongside the existing
`test/fixtures/` conventions used by the rest of the test suite).

## What this is

Regression tests that feed the already-parsed CSV/SQL exports from the ADFIR dataset
(Mendeley 65g9gm8zrd) into the agents as if they were tool output, and assert the agent's
findings match the published solution for each CTF case. This gives a real correctness signal —
"did the investigation reach the right conclusion" — instead of just "did the tool call succeed."

Start with the smallest case (Szechuan Sauce – Desktop) since it has the smallest artifact set.

## Getting the data

1. Download from https://data.mendeley.com/datasets/65g9gm8zrd/1 (check the license terms on that
   page before redistributing anything from it inside this repo — do not commit the raw dataset
   into the repo; keep it in `test/fixtures/adfir/data/` and gitignore that path, downloaded by a
   setup script instead).
2. You only need the "Modified EZ Tools Dataset" → `Szechuan Sauce Desktop` directory for the first
   test: `EventLogs/`, `FileFolderAccess/`, `FileSystem/`, `ProgramExecution/`, `Registry/`.
3. Ground truth for this case comes from the published write-up: DFIR Madness, "The Stolen Szechuan
   Sauce" (https://dfirmadness.com/the-stolen-szechuan-sauce/). Read the walkthrough once and encode
   the specific claims you want to check (e.g. "a specific unauthorized executable was installed and
   run around a specific timestamp") as the assertions below — don't just eyeball the CSVs.

## Directory layout

```
test/fixtures/adfir/
  README.md                 (this file)
  data/                      (gitignored — populated by download-data.sh)
    szechuan-sauce-desktop/
      EventLogs/...
      ProgramExecution/PECmd_Output.csv
      Registry/RECmd_Batch_AllRegExecutablesFoundOrRun_Output.csv
      ...
  loader.ts                  (parses the CSVs into the shapes tools/agents expect)
  szechuan-sauce-desktop.test.ts
```

## How the loader is used

Rather than mocking the Lead Investigator's tool calls one by one, `loader.ts` exposes the case's
artifacts as plain objects (e.g. `programExecutionEvents()`, `registryAsepEntries()`) that a test
can hand directly to a subagent's analysis logic, or — once tool wrappers exist for
MFTECmd/RECmd/PECmd-equivalents (§10.3 of the plan) — feed as the *expected parsed output* to check
a real wrapper's parsing against.

Two levels of test are worth having, cheapest first:
1. **Parser-level**: does our own EZ-Tools-equivalent wrapper (once built) parse a raw CSV/tool
   output into the same normalized shape ADFIR's schema expects? (fast, no LLM involved)
2. **Agent-level**: given the parsed artifacts, does the Disk-Analyst/Lead-Investigator agent's
   summary correctly name the planted finding for this case? (slower, involves an actual model call
   — keep this to one or two cases, not the full suite, to control cost)
