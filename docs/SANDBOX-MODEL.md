# ForceCode DFIR — Sandbox & Execution Model

ForceCode's central security claim: **a compromised agent must not become a compromised
host**. This document describes the executable enforcement, not aspirations.

## 1. Execution policy matrix

| Operation | Host | Sandbox | Default |
|---|:-:|:-:|---|
| Read evidence (hash, list) | Restricted¹ | Yes | Allow |
| Parse evidence (`file`, `exiftool`) | Restricted¹ | Yes | Allow |
| Extract strings | Restricted¹ | Yes | Allow |
| Carve files | Restricted¹ | Yes | Allow |
| Execute suspicious file | **No** | Yes² | Deny unless explicitly approved |
| Network malware analysis | No | Controlled² | Deny by default |
| Shell command (agent) | **No** | n/a | **DENY** |
| Docker execution (control plane) | Restricted³ | Yes | Controlled |
| Privileged host operations | No | No | DENY |

¹ Restricted = argv-only invocation of allowlisted read-only forensic binaries via the shared
exec layer; finite timeout; output cap; custody-logged.
² Sandbox only: network-disabled hardened container; explicit approval; AIR_GAPPED denies all.
³ The `docker` CLI itself is allowlisted for container lifecycle only — never for arbitrary
host payloads.

## 2. Layers of enforcement (in order)

```
Agent decision  ──✗ NOT a control (prompt injection assumed)
UI permission   ──✗ NOT a control (advisory human-in-the-loop only)
──────────────────────────────────────────────────────────
1. Permission config      bash: deny in opencode.json (defense in depth)
2. ExecutionPolicy gate   shell tool run() → assertHostShellAllowed() [two-key override]
3. Shared exec layer      execFile/runAndLog → assertHostBinaryApproved()
                          (allowlist + interpreter denylist, wins over allowlist)
4. SandboxExecutor        assertExecutionPermitted() BEFORE ctx.ask();
                          hardened argv contract; runtime availability fails closed
5. ResourceLimiter        size/depth/count/time/output budgets pre-execution
6. Custody + Audit        every execution/denial recorded (signed / hash-chained)
```

## 3. Host-shell lockdown

- Default: `HOST_SHELL_EXECUTION = DENY` for every agent, regardless of permission rules.
- Two-key administrative override (both required): internal `allowHostShell` flag AND
  environment `FORCECODE_HOST_SHELL=allow`. The autonomous agent cannot set either.
- Every denial is appended to the audit log as `host_execution_blocked` and returned to the
  model as a typed `DIRECT_HOST_EXECUTION_PROHIBITED` error with remediation pointing at
  `SandboxExecutor`.

## 4. Approved host binaries

Only vetted read-only forensic analyzers may spawn on the host (see
`APPROVED_HOST_BINARIES` in `@forcecode/security/src/policy.ts`): identification/metadata
(`file`, `strings`, `exiftool`), hashing utilities, YARA, binwalk, volatility, Sleuth Kit,
carvers, tshark/tcpflow, headless RE tooling (analyzeHeadless, r2), static APK analysis,
and the docker control plane. A separate **forbidden list** (shells/interpreters: sh, bash,
zsh, cmd, powershell, pwsh, python, node, …) rejects those even if someone later adds them
to the allowlist. Unknown binaries are denied (fail closed).

## 5. Container hardening contract

Every sandbox container is created with (asserted by tests):

- `--network none`
- `--cap-drop ALL` + `--security-opt no-new-privileges`
- `--read-only` rootfs
- `/tmp` tmpfs `noexec,nosuid,size=64m`; `/work` tmpfs 256m; `/run-exec` tmpfs 64m
- `--memory`/`--memory-swap` capped (default 512 m, swap disabled beyond limit)
- `--pids-limit 256`, `--cpus 1`
- Evidence staged via **copy** into a scratch dir bound `ro` at `/evidence` (never the
  parent directory); outputs collected at `/output` rw
- Non-root runtime user inside `forcecode-sandbox:latest` (no curl/wget/nc/dig)
- Guaranteed teardown (`finally` → `docker rm -f`); orphan reaper at module load

The image must be built once per deployment (`packages/dfir-tools/sandbox/Dockerfile`);
runtime-unavailable fails closed with a structured denial.

## 6. Regression guarantees

`packages/dfir-tools/test/sandbox-enforcement.test.ts` continuously proves:
direct shell attempts fail; sanctioned runs use the hardened docker argv; bypass attempts
(recursive runtime calls, missing samples, dead daemons) fail closed; hostile artifacts are
staged read-only into isolated containers; and any future code that lets a command reach a
host shell makes the suite — and CI — fail.

## 7. Chain-of-custody key management

- Keys are 256-bit, generated locally on first use; stored at
  `~/.forcecode/keys/custody-keys.json` (POSIX mode 0600; Windows relies on profile ACLs).
- `FORCECODE_CUSTODY_KEYS_DIR` relocates the store; `FORCECODE_CUSTODY_KEY=<hex>` injects a
  key for air-gapped deployments without any file material.
- Rotation: `CustodyKeyStore.rotate()` creates a new active key ID (`ck-YYYYMMDD-xxxx`);
  old keys remain so historical events verify. Verification resolves each event's key by ID.
- Key material NEVER appears in logs, reports, API responses or error messages (tested).

## 8. Resource limits

| Knob | Default | Purpose |
|---|---|---|
| FORCECODE_MAX_FILE_SIZE | 512 MB | single evidence file pre-check |
| FORCECODE_MAX_ARCHIVE_SIZE | 256 MB | archive inputs |
| FORCECODE_MAX_EXTRACTED_SIZE | 2 GB | cumulative extraction (zip-bomb) |
| FORCECODE_MAX_ARCHIVE_FILES | 50 000 | entry-count bomb |
| FORCECODE_MAX_ARCHIVE_DEPTH | 5 | nested-archive recursion |
| FORCECODE_MAX_OUTPUT_SIZE | 64 MB | captured stdout budget |
| FORCECODE_MAX_EXECUTION_TIME | 10 min | global ceiling per invocation |

## 9. Deployment modes (AI egress)

`FORCECODE_DEPLOYMENT_MODE`: CLOUD (default) | ON_PREM | OFFLINE | AIR_GAPPED.
`FORCECODE_DATA_POLICY`: ALLOW_EXTERNAL_AI | DENY_EXTERNAL_AI |
REDACT_BEFORE_EXTERNAL_AI | LOCAL_ONLY. Enforced at SDK resolution in the provider layer;
blocked requests raise typed policy errors and are audited without payload. See
docs/DEPLOYMENT.md for profiles.
