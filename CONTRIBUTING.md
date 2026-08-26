# Contributing to ForceCode DFIR

Thank you for your interest in contributing to **ForceCode DFIR**.

ForceCode DFIR is an AI-native Digital Forensics and Incident Response platform designed for security researchers, DFIR professionals, SOC teams, and security engineers. We welcome contributions that improve reliability, forensic capabilities, investigation workflows, performance, security, and documentation.

## What We Welcome

The following contributions are especially valuable:

* Bug fixes
* Digital forensics and incident response capabilities
* New artifact parsers and forensic modules
* Support for additional evidence formats
* Memory and disk forensic improvements
* PCAP and network-analysis capabilities
* IOC detection and enrichment
* Threat intelligence integrations
* AI/LLM investigation improvements
* AI agent and tool improvements
* Sandbox and evidence-processing improvements
* Performance and reliability improvements
* Security hardening
* Cross-platform compatibility fixes
* CLI/TUI improvements
* Documentation improvements
* Tests and test infrastructure
* Improvements to offline and local-LLM functionality

For security-sensitive functionality, contributors should prioritize safe defaults, evidence integrity, reproducibility, and clear auditability.

> [!NOTE]
> Contributions that introduce major architectural changes, significant UI changes, new external services, or substantial changes to the investigation workflow should be discussed with maintainers before implementation.

If you are unsure whether a contribution fits the project, open an issue or discuss it with a maintainer before investing significant development effort.

---

## Getting Started

Before contributing:

1. Fork the repository.
2. Clone your fork.
3. Create a dedicated branch.
4. Install the development dependencies.
5. Run the existing tests and checks.
6. Make your changes.
7. Add or update tests where appropriate.
8. Verify that your changes do not compromise evidence integrity or existing investigation workflows.
9. Submit a pull request referencing the relevant issue.

Example:

```bash
git clone https://github.com/newCYS/ForceCode-DFIR.git
cd ForceCode-DFIR

git checkout -b fix/example-issue
```

Keep commits focused and avoid mixing unrelated changes.

---

# Development Environment

ForceCode DFIR is primarily developed in **Go**.

The exact requirements may change as the project evolves. Check the repository's `go.mod`, documentation, and development configuration for the currently supported Go version.

Typical development workflow:

```bash
go mod download
go test ./...
go build ./...
```

If the repository provides project-specific scripts or Make targets, prefer those commands where applicable.

---

# Project Structure

The repository is organized around several major components.

The exact structure may evolve, but contributors should generally expect to find:

```text
ForceCode-DFIR/
├── cmd/                 # Application entry points
├── internal/            # Internal application logic
├── pkg/                 # Reusable packages
├── agents/              # AI/agent-related functionality
├── forensic/            # Forensic analysis functionality
├── artifacts/           # Artifact processing
├── sandbox/             # Sandboxing and controlled execution
├── tui/                 # Terminal user interface
├── docs/                # Documentation
├── tests/               # Test infrastructure
├── scripts/             # Development and build scripts
├── go.mod
├── go.sum
├── README.md
└── LICENSE
```

Not every directory may exist in every version of the project. Follow the current repository structure rather than creating duplicate abstractions.

---

# Evidence Integrity

Because ForceCode DFIR is a forensic platform, evidence integrity is a core project principle.

Contributions that process forensic evidence should follow these principles:

* Never modify original evidence by default.
* Prefer read-only access to evidence.
* Preserve original timestamps and metadata where possible.
* Record transformations applied to evidence.
* Make analysis reproducible whenever practical.
* Avoid silently modifying forensic artifacts.
* Clearly distinguish original evidence from derived data.
* Preserve hashes and integrity information where applicable.
* Make destructive operations explicit and difficult to trigger accidentally.
* Maintain an auditable trail for important investigative operations.

When introducing a feature that modifies, extracts, transforms, or exports evidence, document exactly what happens to the source data.

---

# AI and LLM Contributions

ForceCode DFIR uses AI to assist investigators with forensic analysis and investigation workflows.

AI functionality must not be treated as an unquestionable source of truth.

Contributions involving AI should:

* Clearly distinguish AI-generated conclusions from deterministic evidence.
* Provide investigators with access to the underlying evidence.
* Avoid fabricating forensic findings.
* Preserve relevant artifact references.
* Make tool execution auditable.
* Handle model failures gracefully.
* Avoid exposing sensitive evidence unnecessarily.
* Support local/offline execution where practical.
* Avoid sending forensic evidence to external providers without explicit configuration or consent.
* Clearly document external API or model dependencies.

AI-generated analysis should assist investigators rather than silently replace forensic verification.

---

# Security Contributions

Security issues should **not** be disclosed publicly before maintainers have had an opportunity to assess them.

If you discover a vulnerability affecting ForceCode DFIR, follow the repository's security disclosure process where available.

Do not include:

* Real victim data
* Confidential evidence
* Credentials
* API keys
* Private forensic images
* Personally identifiable information
* Sensitive incident-response data

in public issues or pull requests.

Use sanitized reproduction cases whenever possible.

---

# Pull Request Expectations

## Issue First Policy

For substantial changes, open or reference an existing issue before submitting a pull request.

The issue should explain:

* The problem
* Why it matters
* The expected behavior
* Relevant technical context
* Proposed approach, if applicable

Your pull request should reference the issue:

```text
Fixes #123
```

For small, obvious fixes such as documentation corrections or trivial bugs, maintainers may accept a PR without a separate issue.

---

## General Requirements

Pull requests should:

* Solve one problem at a time.
* Be reasonably small and reviewable.
* Include relevant tests.
* Avoid unnecessary dependencies.
* Avoid unrelated refactoring.
* Include documentation when behavior changes.
* Explain how the change was tested.
* Preserve backward compatibility where practical.
* Follow the existing architecture and coding conventions.

Before introducing a new component, search the codebase to determine whether equivalent functionality already exists.

---

# UI and TUI Changes

ForceCode DFIR includes an interactive terminal interface.

For changes to the TUI:

* Keep the interface consistent with existing workflows.
* Avoid unnecessary complexity.
* Consider keyboard accessibility.
* Preserve existing shortcuts where possible.
* Provide screenshots or recordings for substantial visual changes.
* Explain the investigation workflow affected by the change.

Major UI or workflow changes should be discussed with maintainers before implementation.

---

# Forensic Modules and Artifact Parsers

When adding support for a new forensic artifact, document:

* Artifact name
* Operating system
* Artifact location
* Acquisition method
* Relevant file formats
* Parsing logic
* Extracted fields
* Timestamp handling
* Hashing requirements
* Known limitations
* Test evidence
* Expected output

Whenever possible, include sanitized or synthetic test fixtures.

Example:

```text
Artifact
  ├── Acquisition
  ├── Parsing
  ├── Normalization
  ├── Validation
  ├── Correlation
  └── Reporting
```

A parser should fail safely when an artifact is malformed or incomplete.

---

# Testing

Before submitting a pull request, run the relevant test suite.

At minimum:

```bash
go test ./...
```

For changes that affect compilation:

```bash
go build ./...
```

For changes involving forensic processing, test against representative evidence or sanitized fixtures.

For security-sensitive functionality, include negative tests where appropriate.

Examples:

* Malformed artifacts
* Missing files
* Corrupted evidence
* Unexpected timestamps
* Invalid input
* Large files
* Permission errors
* Network failures
* Missing API credentials
* LLM/API failures

A contribution should not require a live external service to run the basic test suite unless explicitly documented.

---

# Offline and Local Operation

ForceCode DFIR is intended to support environments where investigators may need to operate without unrestricted Internet access.

Contributors should avoid making external network connectivity a mandatory dependency unless the feature explicitly requires it.

Where practical:

* Support offline operation.
* Provide local alternatives.
* Fail gracefully when external services are unavailable.
* Clearly identify network-dependent functionality.
* Never silently upload evidence.

---

# Dependencies

New dependencies should have a clear justification.

Before adding a dependency:

* Check whether existing project dependencies already provide the required functionality.
* Consider project size and maintenance burden.
* Review the dependency's license.
* Consider security history and maintenance status.
* Avoid unnecessary runtime dependencies.
* Document externally hosted services where applicable.

Do not introduce dependencies with licenses incompatible with the ForceCode DFIR licensing requirements.

---

# Licensing

ForceCode DFIR is distributed under the **GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)**.

By submitting a contribution, you agree that your contribution may be distributed under the project's applicable license.

All contributors are responsible for ensuring that they have the necessary rights to submit their contributions.

Do not submit code copied from another project unless its license permits inclusion under the project's licensing terms.

Third-party code must retain its applicable copyright and license notices.

See:

```text
LICENSE
```

for the complete license.

---

# Copyright Headers

Where source-file copyright headers are used, follow the project's established format.

A typical header is:

```text
Copyright (C) 2026 ForceCode DFIR contributors

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published
by the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.
```

Do not modify the official AGPLv3 license text itself.

---

# Commit Messages

Use clear and concise commit messages.

Recommended prefixes:

```text
feat:     new functionality
fix:      bug fix
docs:     documentation
test:     tests
refactor: refactoring
perf:     performance improvement
security: security-related improvement
chore:    maintenance
build:    build/tooling changes
```

Examples:

```text
feat: add Windows Prefetch parser
fix: handle corrupted registry hive
docs: update forensic artifact guide
test: add PCAP parser fixtures
security: harden sandbox execution
```

---

# Pull Request Titles

Pull request titles should follow conventional commit style.

Examples:

```text
feat: add Windows event log correlation
fix: prevent crash when evidence file is missing
docs: improve installation documentation
test: add registry parser coverage
perf: optimize artifact indexing
security: restrict sandbox execution
```

A scope can be used when useful:

```text
feat(tui): add investigation timeline
fix(artifact): handle malformed prefetch files
feat(agent): improve IOC correlation
fix(sandbox): prevent unsafe command execution
```

---

# Pull Request Description

Keep pull requests concise and focused.

A good PR description should answer:

### What changed?

Briefly describe the implementation.

### Why?

Explain the problem being solved.

### How was it tested?

List the commands, fixtures, or scenarios used.

Example:

```markdown
## Summary

Adds Windows Prefetch artifact parsing.

## Testing

- go test ./...
- Tested against synthetic Prefetch fixtures
- Tested malformed input handling
- Verified timestamps are normalized correctly
```

Avoid unnecessary walls of text.

AI tools may be used during development, but contributors are responsible for understanding, testing, and reviewing everything they submit.

Do not submit large blocks of unreviewed AI-generated code or documentation.

---

# Issue Requirements

Issues should provide enough information for maintainers to reproduce and understand the problem.

## Bug Reports

Include:

* ForceCode version/commit
* Operating system
* Installation method
* Relevant configuration
* Steps to reproduce
* Expected behavior
* Actual behavior
* Relevant logs
* Minimal reproduction case

Never include secrets or real sensitive evidence.

## Feature Requests

Include:

* The problem
* Why the feature is useful
* Proposed behavior
* Example workflow
* Relevant forensic or security context

For large features, discuss the design with maintainers before implementation.

## Security Issues

Follow the project's security disclosure process rather than publicly exposing exploitable vulnerabilities.

---

# Feature Requests

New functionality should generally begin with a design discussion.

Open an issue describing:

1. The problem.
2. The users affected.
3. Why the functionality belongs in ForceCode DFIR.
4. The proposed behavior.
5. Relevant technical considerations.

Large features may require maintainer approval before implementation.

This is particularly important for:

* New AI agents
* Major TUI workflows
* Evidence-management changes
* New execution engines
* Sandbox functionality
* Authentication and authorization
* External service integrations
* Changes affecting forensic integrity
* Major architectural changes

---

# Contributor Conduct

Contributors are expected to participate professionally and in good faith.

We value:

* Technical discussion
* Respectful disagreement
* Reproducible evidence
* Security-conscious development
* Constructive reviews
* Clear communication
* Respect for maintainers and contributors

Disagreements about implementation are normal. Personal attacks, harassment, spam, malicious contributions, and intentional disruption are not acceptable.

---

# Maintainer Review

Maintainers may request:

* Additional tests
* Documentation
* Smaller commits
* Architectural changes
* Security review
* Performance measurements
* Reproduction steps
* Changes to the implementation

Maintainers may close contributions that:

* Introduce unacceptable security risks
* Break forensic integrity
* Violate project licensing requirements
* Lack sufficient testing
* Duplicate existing functionality
* Introduce unnecessary complexity
* Are unrelated to the stated issue
* Contain malicious or intentionally unsafe behavior

---

# Before Opening a Pull Request

Please verify:

```bash
go test ./...
go build ./...
```

Then check:

* [ ] The change solves the intended problem.
* [ ] Relevant tests were added or updated.
* [ ] Documentation was updated when necessary.
* [ ] No secrets or sensitive evidence are included.
* [ ] No unnecessary dependencies were introduced.
* [ ] Original forensic evidence is not modified unexpectedly.
* [ ] AI-generated code has been reviewed and tested.
* [ ] The PR references the relevant issue when applicable.
* [ ] The PR description explains what changed and how it was tested.
* [ ] The code follows the project's existing conventions.

---

# Thank You

Every contribution helps make ForceCode DFIR more capable, reliable, secure, and useful to the DFIR community.

Whether you are fixing a typo, improving a forensic parser, adding a new investigation capability, improving an AI agent, reporting a vulnerability, or contributing a major feature, thank you for helping build ForceCode DFIR.

**ForceCode DFIR — AI-native Digital Forensics & Incident Response.**
