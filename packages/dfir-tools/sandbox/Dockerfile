# Minimal analysis sandbox image for sandbox-execute.ts.
#
# This is a STARTING POINT, not a finished hardened sandbox. It gives sandbox_execute an image
# to actually run (right now, none exists, so every sandbox_execute call fails at `docker run`).
# Network isolation, resource limits, and read-only rootfs are already enforced at the
# `docker run` layer in sandbox-execute.ts — this image just needs the userland tools a sample
# might need to run/be observed with.
#
# Build once with:
#   docker build -t forcecode-sandbox:latest packages/dfir-tools/sandbox/
#
# Rebuild any time you change this file.

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    strace \
    ltrace \
    file \
    binutils \
    ca-certificates \
    libc6 \
    && rm -rf /var/lib/apt/lists/*

# Deliberately no shell history, no network tools (curl/wget/nc/dig are NOT installed) — a
# sample that wants to "phone home" for a sanity check should find nothing to phone home with,
# on top of --network none already blocking the attempt at the container level. Defense in
# depth, not redundant.

# Non-root by default; sandbox-execute.ts already runs with --read-only + tmpfs mounts, but
# running as non-root inside the container is one more layer if something does escape the
# intended execution path.
RUN useradd -m -u 10001 sandboxuser
USER sandboxuser

WORKDIR /work
