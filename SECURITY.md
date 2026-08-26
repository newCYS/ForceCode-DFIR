# ForceCode DFIR — Security Policy

ForceCode DFIR is a Digital Forensics & Incident Response platform. It processes actively
malicious evidence: malware samples, memory/disk images, PCAPs, hostile documents. Its
security model assumes the evidence is attacking the workstation that holds it.

This policy is ForceCode-specific. It does **not** describe upstream OpenCode's threat model.

## Threat model summary

- Evidence may be malicious; parsers are treated as an attack surface.
- Agents may be prompt-injected; no control depends on model behavior or prompts.
- UI permission dialogs are human-factors tooling, NOT security boundaries.
- Security boundaries are enforced in executable code and proven by automated tests
  (see `docs/SANDBOX-MODEL.md`, `docs/THREAT-MODEL.md`).

## Host execution policy

Direct host shell execution by agents is **denied by default** at the lowest shared
execution layer, independent of permission rules, config, or UI. Enabling it requires a
deliberate two-key administrative override (`FORCECODE_HOST_SHELL=allow` plus the admin
flag) intended only for break-glass maintenance. Every denial is recorded in the
append-only audit trail. Untrusted artifacts execute exclusively inside the hardened,
network-disabled sandbox containers described in `docs/SANDBOX-MODEL.md`.

## Sandbox model

Untrusted code runs only via `sandbox_execute` → `SandboxExecutor`: disposable containers
with `--network none`, all capabilities dropped, read-only rootfs, noexec tmpfs, memory/
pids/cpu ceilings, evidence bind-mounted read-only from a copy-scoped staging directory.
Policy gates run BEFORE any interactive approval; AIR_GAPPED deployments deny sandbox
execution entirely. A regression suite (`packages/dfir-tools/test/sandbox-enforcement.test.ts`)
fails CI if direct execution paths reappear.

## External AI data policy

Deployment modes (`FORCECODE_DEPLOYMENT_MODE`): CLOUD / ON_PREM / OFFLINE / AIR_GAPPED.
Data policies (`FORCECODE_DATA_POLICY`): ALLOW_EXTERNAL_AI / DENY_EXTERNAL_AI /
REDACT_BEFORE_EXTERNAL_AI / LOCAL_ONLY. The router is enforced where model SDKs resolve;
blocked providers raise typed errors and both allow/deny decisions are audited without
prompt payloads. Credential redaction runs on content routed under REDACT policies.

## Chain-of-custody security

Custody events are individually hash-chained AND HMAC-SHA256-signed with machine-local
keys (key IDs + rotation). Verification returns structured results detecting modified,
deleted, reordered, or foreign-signed events; legacy unkeyed entries are linkage-checked
and reported separately. Keys never appear in logs, reports, or API responses. See
`docs/SANDBOX-MODEL.md §7` for key storage/rotation guidance.

## Authentication & authorization

Enterprise identity is provider-neutral: OIDC (Azure AD/Entra-ready), OAuth2, and local
scrypt-based auth for offline installs. RBAC spans users → organizations → teams → cases
with deny-by-default case access and six roles (viewer, analyst, investigator, case_manager,
security_admin, org_admin). All authorization checks run server/service-side.

## Sensitive evidence handling

- Originals are immutable; analysis works on copies; everything is hashed at intake.
- Resource limits reject oversized/bomb inputs before processing.
- Secrets are redacted before content may leave the host under REDACT policies.
- Errors and logs are sanitized so API keys/tokens never leak.

## Supported versions

Security fixes target `main` and the latest tagged release.

## Reporting a vulnerability

1. Preferred: open a GitHub Security Advisory ("Report a vulnerability") on this repository.
2. Include reproduction steps, affected component(s), and impact assessment.
3. Please do not open public issues for exploitable findings.
4. We aim to acknowledge within 5 business days and provide a coordinated timeline.

Out of scope: upstream OpenCode runtime bugs unrelated to DFIR enforcement (report those
upstream), theoretical attacks requiring local admin already present, and social engineering
of operators.

## Security contact

GitHub Security Advisory (preferred). Escalations may reference the contact listed in the
repository owner's profile. Do not email sensitive evidence samples.
