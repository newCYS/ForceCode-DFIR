# ForceCode fix patch

Every file here maps 1:1 onto a path in your repo — copy each one over the corresponding
existing file (they overwrite in place), then run:

```bash
bash script/install-forcecode-cli.sh   # one-time: links `ForceCode` onto your PATH
docker build -t forcecode-sandbox:latest packages/dfir-tools/sandbox/   # one-time: sandbox image
```

Then open a new terminal (or `source ~/.bashrc`) and run `ForceCode`.

## What changed and why

| File | Change |
|---|---|
| `bin/ForceCode` (new) | Launcher that runs the TUI from source via bun — this is what makes `ForceCode` runnable at all. |
| `script/install-forcecode-cli.sh` (new) | One-time installer: symlinks `bin/ForceCode` into `~/.local/bin`. |
| `packages/dfir-tools/sandbox/Dockerfile` (new) | Minimal sandbox image — `sandbox_execute` had nothing to run against before this. |
| `packages/dfir-tools/src/tools/{memory,disk,network,re}/*.ts` | Fixed `ctx.ask({ permission: ... })` strings that didn't match the tool ids registered in `opencode.json` — every per-agent allow/deny/ask rule was silently not applying before this fix. |
| `packages/dfir-tools/src/tools/sandbox/sandbox-execute.ts` | Rewritten: (1) stages the sample into its own scratch dir instead of mounting its entire parent directory into the container, (2) adds `--cap-drop ALL`, `--security-opt no-new-privileges`, `--memory-swap`, (3) reaps orphaned containers from a previous abnormal exit at module load, (4) now calls the shared `logCustodyEntry` from `lib/exec.ts` instead of its own duplicate hash-chaining implementation. |
| `packages/dfir-tools/src/tools/virustotal.ts` | Now logs a custody entry for every lookup (cached, not-found, and found) — previously these external calls left no audit trail at all. |
| `packages/tui/src/logo.ts` | Reverted my earlier rebrand attempt — couldn't verify hand-drawn block-letter alignment without rendering it, and a broken banner is worse than the placeholder. Left a `TODO` comment; do this one in a real terminal. |

## Not fixed, still worth your attention

- `case/case.ts` (Effect-based service) still duplicates the same hash-chain logic as
  `lib/exec.ts`, just on the core side instead of the plugin side. They can't easily share code
  directly (different process/runtime boundary between core and plugin), but it's worth deciding
  whether `case.ts` should be the single source of truth the plugin logs *through* eventually,
  rather than two independently-verified-correct implementations.
- I couldn't run `bun install` / `bun run typecheck` in my environment (no `bun` available here,
  only `node`/`npm`) — I checked these changes for balanced braces and correct import paths by
  hand, but please run `bun run --cwd packages/dfir-tools typecheck` yourself before trusting
  this fully.
