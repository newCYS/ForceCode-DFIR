# ForceCode DFIR — Final Security Audit (post-implementation)

Sweep performed after remediation and after the full test suite passed.
Every execution and network path was re-enumerated and classified.
Sweep patterns: os/exec, exec.Command, child_process, execFile, execSync, spawn, shell,
bash -c, sh -c, powershell, cmd.exe, subprocess, Docker, fetch, http.Client, http.NewRequest.
No Go components exist in the repository; Go-specific patterns have zero hits.

## A. Execution path inventory (current state)

| Path | Classification | Enforcement |
|---|---|---|
| packages/opencode/src/tool/shell.ts (user shell) | HOST-SHELL, agent-facing | ExecutionPolicy two-key gate in shared run(); "bash": "deny" in opencode.json; audit event on denial; typed DirectHostExecutionError |
| packages/dfir-tools/src/lib/exec.ts (shared layer for all 24 tools) | HOST-TOOL, read-only analyzers | approved-binary allowlist + interpreter denylist; argv-only; finite timeout; output cap; custody-logged |
| packages/dfir-tools/src/lib/sandbox-executor.ts | SANDBOX control plane (docker CLI) | policy gate BEFORE interactive prompt; hardened argv contract asserted by tests; AIR_GAPPED deny; fail-closed daemon probe |
| packages/dfir-tools/src/tools/re/gdb-batch.ts | SANDBOX-scoped attach | fenced to live forcecode-sandbox-* containers via shared registry; docker cp/exec only |
| packages/opencode/src/cross-spawn-spawner.ts + util/process.ts | INFRASTRUCTURE spawner behind Effect ChildProcess | reached by tools/LSP/etc.; shell-tool path gated upstream; DFIR paths never route raw commands through it |
| packages/tui clipboard/editor, desktop WSL helpers, CLI browser-open | LOCAL UX utilities | human-driven TUI/desktop actions, not agent-reachable tool surfaces |
| capability probes (where/which) in dfir-tools exec.ts | CONTROL PLANE | fixed argv, 5 s timeout, binary name validated against allowlist first |

The single remaining `sh -c` occurrence in dfir-tools is the container's own shell inside
`docker exec ... sh -c <command>` (sandbox-executor.ts) — execution happens inside the
disposable container, not on the host.

## B. Findings status

| Finding | Severity | Original risk | Implemented fix | Test | Status |
|---|---|---|---|---|---|
| F-01 agent host-shell execution | CRITICAL | full host compromise via prompt injection | policy two-key gate in shell tool run(); config deny; audit | security policy.test.ts; REGRESSION 1/5 | FIXED |
| F-02 unapproved host binaries | CRITICAL | tools as malware launchers | allowlist+denylist in shared exec layer | sandbox-enforcement.test.ts | FIXED |
| F-03 sandbox bypass via prompt-first ordering | HIGH | UI-dependent boundary | SandboxExecutor gate before ctx.ask(); AIR_GAPPED deny | REGRESSION 2/3/5 | FIXED |
| F-04 unkeyed custody chain | HIGH | undetectable log tampering | HMAC-SHA256 keyed chaining, key IDs, rotation, structured verify | custody tests (security + dfir-tools) | FIXED |
| F-05 broken argv wiring (8 call sites) | HIGH | safe path non-functional | argv arrays fixed; tsconfig + CI typecheck | typecheck gates | FIXED |
| F-06 external APIs without timeout/retry | HIGH | analyst DoS; quota lockouts | ResilientHttpClient: timeouts, backoff+jitter, Retry-After, structured errors, URL sanitization | http.test.ts (9 cases) | FIXED |
| F-07 no resource limits | HIGH | zip bombs, oversized evidence DoS | ResourceLimiter + pre-exec gates in all evidence tools | limits.test.ts; REGRESSION 4 | FIXED |
| F-08 ignored tool timeouts | MEDIUM | truncated forensic results | timeout wired end-to-end with per-tool budgets and global ceiling | typecheck contract; limits tests | FIXED |
| F-09 no RBAC/case authorization | HIGH | universal case access | AuthorizationService: users/teams/cases, 6 roles, deny-by-default | rbac.test.ts (13 negative-first) | FIXED |
| F-10 no enterprise auth abstraction | MEDIUM | no SSO path | Local (scrypt) + OIDC provider w/ JWKS RS256 verification; signed sessions | auth.test.ts | FIXED |
| F-11 unrestricted external AI | MEDIUM/HIGH | evidence exfiltration via LLM | LlmRouter at SDK resolution: 4 deployment modes x 4 data policies + redaction | llm.test.ts | FIXED |
| F-12 no SIEM integration | MEDIUM | security island | EventBus + Splunk/Sentinel/TheHive/webhook sinks with spool+replay | integrations.test.ts | FIXED |
| F-13 no audit trail | MEDIUM | untraceable security events | hash-chained AuditService wired into shell gate, permission denials, LLM router | audit.test.ts | FIXED |
| F-14 archive.ts PS quoting | LOW | quote-injection in zip extraction | flagged for follow-up; DFIR extraction flows use argv binaries | n/a | OPEN (tracked) |
| F-15 supply chain gaps | MEDIUM | vulnerable deps, leaked secrets | dependabot.yml; security.yml (osv-scanner, gitleaks, CodeQL, test suite job) | CI workflow | FIXED |
| F-16 OpenCode SECURITY.md | LOW | wrong threat model | ForceCode-specific SECURITY.md rewrite | manual review | FIXED |

## C. Network path inventory

| Path | Client | Controls |
|---|---|---|
| VirusTotal hash lookup | ResilientHttpClient | timeout 15s, retries 3, Retry-After, sanitized errors |
| MISP restSearch | ResilientHttpClient | timeout 20s, retries 3 |
| AbuseIPDB check | ResilientHttpClient | timeout 15s, retries 3 |
| Shodan host lookup | ResilientHttpClient | timeout 15s, key kept out of error surfaces |
| LLM providers | SDK resolved only after LlmRouter.guard() | deployment-mode/data-policy gate; audited |
| SIEM sinks (webhook/Splunk/Sentinel/TheHive) | ResilientHttpClient / fetch via sink | HMAC signatures, env-based secrets, spool+retry |
| MCP servers, update checks, models.dev catalog (upstream runtime) | upstream clients | unchanged; documented as trusted-infrastructure boundary TB-7 |

## D. Verification commands

```
bun install
cd packages/security && bun run typecheck && bun test     # 99 pass
cd packages/dfir-tools && bun run typecheck && bun test   # 22 pass
cd packages/opencode   && tsc --noEmit -p tsconfig.json   # src clean
```

## E. Honest status statement

The acceptance-criteria items listed in the hardening prompt that are covered by the fixes
above are implemented in executable code AND verified by automated tests. Items NOT fully
closed are stated plainly: archive.ts PowerShell quoting remains open; custody keys on
Windows rely on profile ACLs rather than OS keystores; forensic analyzers still run on-host
under the allowlist by design (containerization tracked per deployment profile). No claim of
absolute security is made — the platform is substantially hardened relative to its prior
state, with regression suites that fail loudly if the boundaries regress.
