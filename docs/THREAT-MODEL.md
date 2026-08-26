# ForceCode DFIR — Threat Model

## 1. Assets

| Asset | Description | Sensitivity |
|---|---|---|
| Forensic evidence | Images, memory dumps, PCAPs, samples, documents | Critical — often contraband/PII/secrets |
| Cases | Investigations binding evidence + findings + custody | Critical |
| Chain-of-custody records | Tamper-evident event log; legal defensibility | Critical (non-repudiation) |
| Custody signing keys | HMAC keys authenticating custody events | Critical |
| Investigator identities | Users, roles, sessions | High |
| API keys | VT/MISP/Shodan/AbuseIPDB/LLM credentials | High |
| LLM prompts | Evidence-derived content sent to AI providers | High (exfiltration channel) |
| Findings & reports | Analytical conclusions | Medium-High |

## 2. Threat actors

1. **Malicious artifact** — active content inside evidence: exploits against parsers,
   decompression bombs, malware that "phones home" if ever executed on host.
2. **Compromised analyst account** — stolen credentials/session tokens.
3. **Malicious insider** — attempts to alter custody history or access foreign cases.
4. **Prompt-injected agent** — the LLM is socially engineered into destructive tool calls
   (`bash -c`, evidence exfiltration via webfetch, sandbox escapes).
5. **Compromised/misbehaving AI provider** — receives evidence-derived prompts.
6. **Compromised plugin / malicious MCP server** — supply-chain code running in-process.
7. **External network attacker** — targets the server mode HTTP surface and integrations.

## 3. Trust boundaries

```
User
 |
 v
TUI/API  ──── [TB-1] authentication + session validity
 |
 v
Authorization (AuthorizationService, deny-by-default case grants)
 |
 v
Case Engine  ──── [TB-2] every sensitive operation re-checked service-side
 |
 +--> Evidence Store        [TB-3] size limits, no in-place mutation, hash-on-intake
 |
 +--> ExecutionPolicy       [TB-4] host shell DENY; approved-binary allowlist;
 |                            untrusted execution ONLY via SandboxExecutor
 +--> SandboxExecutor       [TB-5] container: network none, caps dropped, RO rootfs,
 |                            resource ceilings; policy gate BEFORE user prompt
 +--> LLM Router            [TB-6] deployment mode + data policy decide egress;
 |                            redaction before external providers; audited w/o payload
 +--> External APIs         [TB-7] ResilientHttpClient only: timeouts/retries/
 |                            Retry-After; secrets never logged
 +--> SIEM Event Bus        [TB-8] signed webhooks; spool+replay; env-based secrets
 |
AuditService  <──── all of the above emit events (hash-chained audit.jsonl)
```

## 4. Security assumptions

- The host kernel and container runtime are trusted more than any agent decision.
- Evidence is hostile until proven otherwise: parsing tools are argv-only, allowlisted,
  read-only analyzers; dynamic execution happens exclusively in disposable containers.
- The LLM can be manipulated at any time; therefore **no security control may depend on
  model behavior, system prompts, or UI confirmations**. Controls live in executable code.
- Custody keys never leave the machine (or air-gapped secret injection); compromise of an
  analyst session does NOT confer custody-signing capability beyond legitimate appends.
- Deny is the default for: unknown operations, unknown binaries, unknown cases, oversized
  inputs, invalid signatures, external AI in restricted modes, missing timeouts.

## 5. Abuse-case matrix (negative-first guarantees)

| Attempted abuse | Enforced by | Verified by |
|---|---|---|
| Agent runs `bash -c …` on host | ExecutionPolicy gate in shell tool `run()` | policy.test.ts, REGRESSION 1 |
| Tool spawns non-allowlisted binary | shared exec layer allowlist/denylist | REGRESSION 1/5 |
| Execute sample outside sandbox | SandboxExecutor is the only run path; gdb fenced to live containers | REGRESSION 2/3 |
| Approve sandbox dialog in AIR_GAPPED mode | policy gate runs before prompt | REGRESSION 5 |
| Edit/delete/reorder custody.jsonl | HMAC chain + structured verify | custody.test.ts |
| Sign forged custody with own key | key-ID resolution rejects unknown keys | custody.test.ts |
| Viewer modifies case / analyst escalates role | AuthorizationService typed denials | rbac.test.ts |
| Send prompts to cloud LLM in ON_PREM/OFFLINE/AIR_GAPPED | LlmRouter at SDK resolution | llm.test.ts |
| Leak API keys through errors | sanitized URLs/headers in client | http.test.ts |
| Zip bomb / oversized image | pre-exec limits + extraction guard | limits.test.ts |
| Hide activity from SOC | audit trail + SIEM bus | audit.test.ts, integrations.test.ts |
