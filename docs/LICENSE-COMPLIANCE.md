# ForceCode DFIR — License & Provenance Compliance

**Status:** informational engineering document; not legal advice.

## 1. Upstream project

| Item | Value |
|---|---|
| Upstream | OpenCode (`https://github.com/anomalyco/opencode` and opencode.ai distribution) |
| Upstream license | MIT License, "Copyright (c) 2025 opencode" (preserved verbatim in root `LICENSE`) |
| Relationship | ForceCode DFIR is a fork/rebrand with substantial original additions |

## 2. ForceCode license position

- The repository continues to distribute upstream-derived code under **MIT**, matching the
  upstream license. The `LICENSE` file retains the upstream copyright notice; ForceCode
  additions are likewise MIT.
- Required MIT attribution (license text + copyright notice) is preserved in the root
  `LICENSE`. It MUST NOT be removed in future rebrands.
- No unsupported legal claims are made here about trademark status of "OpenCode"; the
  product identity "ForceCode / ForceCode DFIR" is used for the fork's own naming, while
  upstream attribution remains in LICENSE, this document, and package metadata
  (`@opencode-ai/*` workspace package names are retained to keep provenance traceable).

## 3. Derived vs original code

| Area | Provenance |
|---|---|
| `packages/opencode`, `packages/core`, TUI/desktop/server/sdk/console/etc. | Upstream OpenCode, modified for DFIR branding, host-shell lockdown, LLM policy hooks |
| `packages/dfir-tools` | ForceCode-original (Phase 1–3 DFIR tooling), plus security hardening |
| `packages/security` (@forcecode/security) | ForceCode-original: execution policy, RBAC, auth/OIDC, cryptographic custody, audit, LLM DLP, SIEM bus, resilient HTTP, resource limits |
| `.github/workflows/security.yml`, dependabot config, docs/SECURITY-AUDIT.md, docs/THREAT-MODEL.md, docs/SANDBOX-MODEL.md, docs/DEPLOYMENT.md, benchmarks/ | ForceCode-original |

## 4. Dependency license considerations

- Primary runtime deps of new code: none beyond Node/Bun built-ins (crypto, fs, child_process,
  http) and existing workspace deps (`zod` via dfir-tools). MIT/BSD/Apache-class footprint.
- The monorepo's broader dependency set is inherited from upstream; license aggregation for
  distributed bundles should be regenerated from the lockfile at release time (existing
  publish pipeline territory).
- New CI tooling (osv-scanner, gitleaks, CodeQL) runs as GitHub Actions and does not change
  shipped-code licensing.

## 5. Attribution requirements

- Keep upstream MIT text + copyright in `LICENSE` (done).
- Keep `@opencode-ai/*` package names/internal identifiers where code is shared (done).
- SECURITY.md, README and FORCECODE.md must continue to distinguish:
  - *Upstream OpenCode components* — session runtime, TUI, provider plumbing.
  - *ForceCode DFIR original modifications* — everything under `packages/dfir-tools`,
    `packages/security`, execution/custody/RBAC/DLP enforcement, and security documentation.

## 6. Unresolved questions

1. Whether the project will pursue a distinct license for ForceCode-original packages
   (e.g., Apache-2.0 for patent grant) — currently uniform MIT keeps compliance simple.
2. Trademark handling for the ForceCode name in public distributions (outside scope here).
3. If upstream files are ever vendored into closed distribution artifacts, regenerate the
   dependency-license inventory and re-review copyleft-adjacent transitive deps.
