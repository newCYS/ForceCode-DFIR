# ForceCode DFIR — Agent Operating Rules

## Safety Boundaries (Non-Negotiable)

These rules are now enforced by executable code (@forcecode/security), not merely described:
host-shell lockdown at the shared exec layer, sandbox-only untrusted execution, HMAC-signed
custody chains, RBAC/case authorization, LLM deployment-mode policy and audit logging.
See docs/SANDBOX-MODEL.md and docs/SECURITY-AUDIT.md.

### 1. No Malware Execution Outside the Sandbox
- `sandbox_execute` is the **only** path to running an untrusted sample.
- Always requires explicit `ctx.ask()` permission prompt (no `always`-allow default).
- Every invocation is logged to chain-of-custody with container image hash, sample hash, and full monitor output.
- Network is disabled by default inside the sandbox.

### 2. No Offensive Tooling Reuse for Attack
- `gdb`, format-string, DLL-injection style tools are dual-use.
- ForceCode DFIR only exposes them in **analysis** modes:
  - Batch-mode scripting against a sample
  - Controlled sandbox process analysis
- **Never** as a generic exploit-crafting or remote-injection tool against arbitrary/live third-party targets.
- Do not wire up "inject DLL into PID" as a general tool.

### 3. Password/Hash Cracking is Rate/Scope Gated
- `hashcat`, `john`, `pdfcrack` are fine for cracking a password recovered **from the case's own evidence**.
- Not a general-purpose cracking service.
- Must be explicitly authorized per invocation.

### 4. C2/Tunneling Tools are Detection/Analysis Only
- `dnscat2` and similar tools: the network analyst agent **parses pcaps** for tunneling indicators.
- ForceCode DFIR **never** stands up a live tunnel.

### 5. KeePass Scope
- KeePass is a password manager, not an analysis tool.
- If included: scope strictly to "read an extracted `.kdbx` file's structure/metadata for a case."
- **Never** live credential management.

### 6. GUI-Only Tools Dropped
These tools are dropped from the CLI-only build:
- Hopper, IDA GUI, Binary Ninja GUI
- GIMP, Audacity, Sonic Visualiser
- Registry Dumper, "repair image online tool"

Where a headless/CLI mode exists, use that instead:
- Ghidra headless (`analyzeHeadless`)
- IDA `idat`/idalib
- Binary Ninja headless API

### 7. Evidence Integrity
- Never modify original evidence files.
- All analysis operates on copies in `extracted/` or `work/` directories.
- Hash all evidence on intake and after any transformation.
- Chain-of-custody log is append-only and hash-chained.

### 8. Chain of Custody
- Every tool invocation must log: tool name, arguments, input hash, output hash, timestamp, operator.
- The custody log is tamper-evident (each line includes hash of previous line).
- Evidence Manager agent narrates/QA's the log.

## Agent Hierarchy

```
Lead Investigator (primary)
├── Memory Analyst (subagent)
├── Disk Analyst (subagent)
├── Network Analyst (subagent)
├── Malware Analyst (subagent)
├── Doc/Media Analyst (subagent)
├── Mobile Analyst (subagent)
└── Evidence Manager (subagent)
```

## Investigation Workflow

1. **Intake**: Add evidence to case, compute hashes, log to custody.
2. **Triage**: Lead Investigator runs `file`, `strings`, `exiftool`, `hashing` to identify artifacts.
3. **Delegation**: Lead Investigator delegates specialized analysis to subagents.
4. **Findings**: Subagents return structured findings; Lead Investigator updates case timeline.
5. **Report**: Evidence Manager assembles final report (md/pdf/json/stix).

## Case Structure

```
~/.forcecode/cases/CASE-<date>-<seq>/
├── original/          # Read-only evidence copies (hashed on intake)
├── extracted/         # Tool outputs, carved files, memory dumps
├── work/              # Temporary analysis workspace
├── reports/           # Final reports
├── custody.jsonl      # Append-only, hash-chained custody log
├── timeline.json      # Machine-readable investigation timeline
└── notes.md           # Investigator notes
```
