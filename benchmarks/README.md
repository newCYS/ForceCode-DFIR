# ForceCode DFIR — Benchmarks

Reproducible performance/quality benchmark framework. **No results are claimed here**;
this directory provides the harness structure. When benchmark sources/datasets are
provided, integrate them under the matching area and record results in
`results/<area>/<dataset>.<version>.json`.

## Areas

```
benchmarks/
├── README.md                     ← this file
├── MANIFEST.schema.json          ← required metadata for every run
├── datasets/                     ← dataset pointers (URLs/hashes), never large blobs
│   └── README.md
├── suites/
│   ├── artifact-processing/      ← strings/exiftool/file-ident throughput + accuracy
│   ├── memory-analysis/          ← volatility3 plugin latency vs image size
│   ├── pcap-analysis/            ← tshark summary/filter + tcpflow reassembly rates
│   ├── ioc-detection/            ← yara/binwalk detection precision/recall on corpora
│   ├── timeline-correlation/     ← custody/timeline rebuild cost per 10k events
│   ├── sandbox-execution/        ← container create/exec/teardown overhead
│   ├── llm-reasoning/            ← agent task success rate per provider/model
│   └── end-to-end-investigation/← scripted case walkthroughs (time, tool calls)
└── results/                      ← committed run outputs (JSON, one per manifest)
```

## Required metadata for every result

Every benchmark run MUST capture (see `MANIFEST.schema.json`):

| Field | Meaning |
|---|---|
| dataset | name + version/SHA of inputs |
| hardware | CPU/RAM/storage profile of the runner |
| runtime | bun/node versions, OS, container runtime where relevant |
| configuration | resource limits, deployment mode, sandbox flags |
| model | provider/model for LLM benchmarks, incl. temperature/seed when applicable |
| result | primary metric(s) with units |
| reproducibility | exact commands, commit SHA, random seed |

Rules: deterministic where possible (seeded); report environment variance; never invent or
extrapolate numbers; results without a complete manifest are invalid.
