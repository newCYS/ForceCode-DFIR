# ForceCode DFIR — Deployment Profiles

## Profile 1 — Individual Investigator

Local workstation, single operator.

- Auth: `LocalAuthProvider` (scrypt credentials) or unattended single-user mode.
- RBAC: optional; a default org with one org_admin is provisioned on first run.
- AI: `FORCECODE_DEPLOYMENT_MODE=CLOUD` (default) or LOCAL_ONLY for privacy-sensitive work.
- Sandbox: Docker Desktop / native dockerd required for any dynamic execution.
- SIEM: disabled by default.
- Custody keys: auto-generated at `~/.forcecode/keys` on first custody write.

## Profile 2 — Enterprise SOC

Multi-analyst, centralized policy.

- Auth: OIDC against Azure AD/Entra (or any compliant IdP). Map IdP groups → ForceCode
  roles via `roleMappings` (`SOC-Analysts→analyst`, `DFIR-Leads→investigator`,
  `SecAdmins→security_admin`). Client secret supplied through env reference
  (`env:FORCECODE_OIDC_CLIENT_SECRET`) — never in config files.
- RBAC: organizations → teams (SOC Team, DFIR Team) → cases with explicit membership;
  deny-by-default case access; case managers administer members without evidence rights.
- AI: `FORCECODE_DEPLOYMENT_MODE=ON_PREM` + internal inference endpoint
  (vLLM/Ollama behind the firewall); `FORCECODE_DATA_POLICY=REDACT_BEFORE_EXTERNAL_AI`
  where hybrid flows are approved.
- SIEM: EventBus sinks for Splunk HEC / Sentinel DCR / TheHive / signed webhooks; secrets
  referenced by env name; durable spool survives outages.
- Audit: central collection of each node's hash-chained `audit.jsonl`.
- Server mode: set `OPENCODE_SERVER_PASSWORD` (basic auth) and TLS-terminating reverse
  proxy; never expose server mode unauthenticated.

## Profile 3 — Air-Gapped / Classified

No external connectivity whatsoever.

- `FORCECODE_DEPLOYMENT_MODE=AIR_GAPPED`: all AI provider traffic denied at policy level,
  sandbox execution disabled (container runtimes out of scope), external intel tools (VT/
  MISP/Shodan/AbuseIPDB) will fail closed if invoked.
- LLM: none, or local-only inference in OFFLINE mode where policy permits.
- Custody: inject signing key via `FORCECODE_CUSTODY_KEY` from the site's secret store;
  no key file leaves the enclave.
- Evidence transfer is manual/media-based; every import is hashed into custody at intake.
- Verification workflow: run custody verification per case before export; attach the
  structured verification result to the final report.

## Environment variable reference

| Variable | Values | Purpose |
|---|---|---|
| FORCECODE_DEPLOYMENT_MODE | CLOUD / ON_PREM / OFFLINE / AIR_GAPPED | AI egress boundary |
| FORCECODE_DATA_POLICY | ALLOW_EXTERNAL_AI / DENY_EXTERNAL_AI / REDACT_BEFORE_EXTERNAL_AI / LOCAL_ONLY | DLP posture |
| FORCECODE_HOST_SHELL | allow (+ admin flag) | two-key host-shell override |
| FORCECODE_CUSTODY_KEYS_DIR | path | relocate keystore |
| FORCECODE_CUSTODY_KEY | hex | inject signing key |
| FORCECODE_AUDIT_DIR | path | relocate audit log |
| FORCECODE_MAX_FILE_SIZE / _ARCHIVE_SIZE / _EXTRACTED_SIZE / _ARCHIVE_FILES / _ARCHIVE_DEPTH / _OUTPUT_SIZE / _EXECUTION_TIME | numbers | resource limits |
