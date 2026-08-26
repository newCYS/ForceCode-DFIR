# ForceCode DFIR

<p align="center">
  <img src="logo.png" alt="ForceCode DFIR Logo" width="600">
</p>

<p align="center">
  <b>Advanced AI-Native Digital Forensics & Incident Response Platform</b>
</p>

<p align="center">
  Investigate evidence. Correlate artifacts. Reason with agents.
</p>

<p align="center">
  <a href="README.md">English</a> |
  <a href="README.zh.md">简体中文</a> |
  <a href="README.zht.md">繁體中文</a> |
  <a href="README.ko.md">한국어</a> |
  <a href="README.de.md">Deutsch</a> |
  <a href="README.es.md">Español</a> |
  <a href="README.fr.md">Français</a> |
  <a href="README.it.md">Italiano</a> |
  <a href="README.da.md">Dansk</a> |
  <a href="README.ja.md">日本語</a> |
  <a href="README.pl.md">Polski</a> |
  <a href="README.ru.md">Русский</a> |
  <a href="README.bs.md">Bosanski</a> |
  <a href="README.ar.md">العربية</a> |
  <a href="README.no.md">Norsk</a> |
  <a href="README.br.md">Português (Brasil)</a> |
  <a href="README.th.md">ไทย</a> |
  <a href="README.tr.md">Türkçe</a> |
  <a href="README.uk.md">Українська</a> |
  <a href="README.bn.md">বাংলা</a> |
  <a href="README.gr.md">Ελληνικά</a> |
  <a href="README.vi.md">Tiếng Việt</a>
</p>

---

## Security Architecture

ForceCode enforces security in executable code, not prompts:

* **Host execution lockdown** - agents cannot run shell commands on the analyst host; untrusted samples execute only in hardened, network-disabled sandbox containers (see [docs/SANDBOX-MODEL.md](docs/SANDBOX-MODEL.md)).
* **Cryptographic chain of custody** - HMAC-signed, hash-chained custody events with key rotation; tampering is detectable via structured verification.
* **RBAC + enterprise auth** - users, teams, and deny-by-default case authorization; OIDC-ready identity layer for Azure AD/Entra.
* **AI data-loss prevention** - CLOUD / ON_PREM / OFFLINE / AIR_GAPPED deployment modes with redaction policies before evidence reaches external LLMs ([docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).
* **SIEM integration** - Splunk HEC, Microsoft Sentinel, TheHive, signed webhooks ([docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)).

See [SECURITY.md](SECURITY.md) for the full security policy and reporting process.
## 🚀 Quick Install

Install ForceCode DFIR with a single command on supported Linux environments, including Kali Linux and WSL:

```bash
curl -fsSL https://raw.githubusercontent.com/newCYS/ForceCode-DFIR/main/install.sh | bash
```

Then launch ForceCode:

```bash
forcecode
```

---

## 🧠 What is ForceCode DFIR?

**ForceCode DFIR** is an AI-native Digital Forensics & Incident Response platform designed to help investigators analyze, correlate, and reason over digital evidence through an agentic investigation architecture.

Instead of treating AI as a simple chatbot, ForceCode uses specialized agents and forensic tooling as components of a unified investigation workflow.

The goal is to transform:

```text
Raw Evidence
     │
     ▼
Collection
     │
     ▼
Forensic Analysis
     │
     ▼
Artifact Extraction
     │
     ▼
IOC Detection
     │
     ▼
Evidence Correlation
     │
     ▼
AI-Assisted Reasoning
     │
     ▼
Investigator Findings
     │
     ▼
Forensic Report
```

into a single investigator-controlled workflow.

---

## ⚔️ Core Capabilities

### 🔎 Digital Forensics

Analyze and investigate:

* Disk images
* Filesystems
* Windows artifacts
* Registry hives
* Event logs
* Browser artifacts
* Prefetch
* Persistence mechanisms
* Execution artifacts
* User activity
* File metadata
* System configuration

### 🧠 AI Investigation Agents

ForceCode uses specialized agents designed for different investigative tasks.

Examples include:

* Investigation Agent
* Artifact Analysis Agent
* Memory Forensics Agent
* Network Forensics Agent
* IOC Hunter
* Timeline Analysis Agent
* Evidence Correlation Agent
* Malware Analysis Agent
* Reporting Agent

Agents can work independently or cooperate as part of a larger investigation workflow.

### 💾 Memory Forensics

Investigate volatile evidence including:

* Processes
* Network connections
* Loaded modules
* DLLs
* Handles
* Command lines
* Credentials and authentication artifacts
* Suspicious processes
* Injection indicators
* Rootkit indicators

### 🌐 Network Forensics

Analyze network evidence such as:

* PCAP files
* DNS traffic
* HTTP/HTTPS metadata
* TCP/UDP connections
* IP addresses
* Domains
* Network sessions
* Suspicious communication patterns
* Command-and-control indicators

### 🧬 Evidence Correlation

ForceCode connects evidence across multiple sources.

For example:

```text
Process
   │
   ├── User
   ├── File
   ├── Registry Key
   ├── Network Connection
   ├── Domain
   ├── IP Address
   └── Timestamp
```

This allows investigators to move from isolated artifacts toward a broader understanding of an incident.

### 🛡️ IOC Investigation

Identify and investigate:

* IP addresses
* Domains
* URLs
* File hashes
* Filenames
* Registry keys
* Processes
* User accounts
* Persistence indicators
* Malware indicators

External intelligence sources can be integrated where appropriate.

### 📊 Timeline Analysis

Build investigative timelines from multiple evidence sources and correlate events across:

* Process execution
* File creation/modification
* Registry changes
* User activity
* Network connections
* Authentication events
* Persistence mechanisms

### 🔐 Chain of Custody

ForceCode is designed with forensic integrity in mind.

Investigation workflows can track:

* Evidence sources
* Evidence hashes
* Acquisition information
* Analyst actions
* Tool executions
* Generated artifacts
* Findings
* Investigation events

### 🧪 Sandboxed Analysis

Potentially dangerous or untrusted artifacts can be analyzed within controlled environments where supported.

The sandbox architecture is intended to isolate analysis workflows and reduce the risk of contaminating the investigator's environment.

---

# 🤖 Agentic DFIR Architecture

ForceCode is built around an **agentic investigation architecture**.

```text
                         ┌──────────────────────┐
                         │     Investigator     │
                         └──────────┬───────────┘
                                    │
                                    ▼
                         ┌──────────────────────┐
                         │     ForceCode TUI    │
                         │ Investigation Layer  │
                         └──────────┬───────────┘
                                    │
             ┌──────────────────────┼──────────────────────┐
             │                      │                      │
             ▼                      ▼                      ▼
      ┌─────────────┐       ┌─────────────┐       ┌─────────────┐
      │ Investigation│       │ Memory      │       │ Network     │
      │ Agent        │       │ Agent       │       │ Agent       │
      └──────┬──────┘       └──────┬──────┘       └──────┬──────┘
             │                     │                     │
             └─────────────────────┼─────────────────────┘
                                   │
                                   ▼
                         ┌──────────────────────┐
                         │ Evidence & Tooling   │
                         ├──────────────────────┤
                         │ Disk / Memory / PCAP │
                         │ Registry / Logs      │
                         │ Files / Artifacts    │
                         │ DFIR Utilities       │
                         └──────────┬───────────┘
                                    │
                                    ▼
                         ┌──────────────────────┐
                         │ Evidence Correlation │
                         │ Investigation Graph  │
                         └──────────┬───────────┘
                                    │
                                    ▼
                         ┌──────────────────────┐
                         │ Findings / Timeline  │
                         │ IOCs / Report / Case │
                         └──────────────────────┘
```

---

# 🖥️ Terminal-Native Investigation

ForceCode is designed as a powerful terminal-native DFIR environment.

Investigators can work directly with:

```text
Cases
Evidence
Artifacts
Agents
Tools
Commands
Findings
Timelines
Reports
```

without leaving the investigation environment.

The interface is designed around keyboard-driven workflows and rapid forensic investigation.

---

# 🔬 Supported Evidence

ForceCode is designed to work across multiple evidence classes.

| Evidence  | Examples                              |
| --------- | ------------------------------------- |
| Disk      | Disk images, partitions, filesystems  |
| Memory    | RAM dumps, processes, modules         |
| Network   | PCAP, DNS, HTTP, connections          |
| Windows   | Registry, Event Logs, Prefetch        |
| Files     | Metadata, hashes, suspicious files    |
| Browser   | History, cookies, downloads           |
| Execution | Processes, command lines, persistence |
| Identity  | Users, authentication, sessions       |
| Timeline  | Cross-artifact event correlation      |

---

# 🧩 Extensible Architecture

ForceCode is designed to be extended with:

* Custom agents
* DFIR tools
* Artifact parsers
* IOC providers
* Intelligence APIs
* LLM providers
* Local models
* Sandboxes
* Evidence processors
* Reporting engines
* Custom investigation workflows

The architecture is intended to allow new forensic capabilities to be added without redesigning the entire platform.

---

# 🔐 Security & Evidence Integrity

ForceCode is designed for security-sensitive investigative environments.

Key principles include:

* Evidence-first analysis
* Read-only evidence handling where possible
* Cryptographic hashing
* Auditability
* Investigation state tracking
* Controlled tool execution
* Sandboxed analysis
* Investigator-controlled AI actions
* Reproducible investigation workflows

AI-generated conclusions should always be treated as **investigative assistance**, not as an automatic replacement for forensic validation.

---

# 🧪 Development

Clone the repository:

```bash
git clone https://github.com/newCYS/ForceCode-DFIR.git
cd ForceCode-DFIR
```

Install dependencies:

```bash
pnpm install
```

Build the project:

```bash
pnpm build
```

Run ForceCode in development mode:

```bash
pnpm dev
```

---

# 🧑‍💻 Contributing

Contributions are welcome.

You can contribute through:

* New forensic artifact parsers
* Investigation agents
* DFIR integrations
* Detection logic
* IOC providers
* Timeline processors
* Evidence correlation
* UI improvements
* Documentation
* Testing
* Security research

Before submitting a pull request, please review the project's contribution guidelines.

---

# 🗺️ Roadmap

ForceCode is actively evolving toward a complete AI-native DFIR platform.

Planned capabilities include:

* [ ] Advanced Windows artifact analysis
* [ ] Automated memory investigations
* [ ] Advanced PCAP investigation
* [ ] Cross-source evidence graph
* [ ] AI-powered timeline reconstruction
* [ ] Automated IOC discovery
* [ ] Malware analysis workflows
* [ ] Advanced sandbox orchestration
* [ ] Case management
* [ ] Collaborative investigations
* [ ] Automated forensic reporting
* [ ] Local LLM support
* [ ] Multi-agent investigation workflows
* [ ] Evidence provenance graph
* [ ] Plugin ecosystem
* [ ] SOC integration
* [ ] Threat-intelligence integrations

---

# ⚠️ Disclaimer

ForceCode DFIR is intended for:

* Digital forensics
* Incident response
* Security research
* Malware analysis
* Education
* Authorized investigations
* Defensive security operations

Only use ForceCode against systems, networks, accounts, and evidence that you are authorized to investigate.

The developers are not responsible for misuse of the software.

---

# 📜 License

ForceCode DFIR is distributed under the **ForceCode Community License**.

The Community License permits personal, educational, academic, research, and other qualifying non-commercial use.

**Commercial and enterprise deployments require a separate commercial license.**

See [`LICENSE`](./LICENSE) for the complete terms.

---

# 🌐 ForceCode DFIR

**ForceCode DFIR**

> **Investigate with evidence. Reason with agents.**

Built for investigators, researchers, defenders, and the next generation of digital forensics.
