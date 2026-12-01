# CNCF Working Docs & Conformance Vectors — Static Code-to-Cloud Entitlement SBOMs (E-SBOMs)

This folder contains the concise working-document drafts, machine-readable control definitions, and conformance vectors for integrating **Static Code-to-Cloud Entitlement SBOMs (E-SBOMs)** into cloud-native supply chain and AI agent security workflows.

## Contents

| Artifact | Purpose | Target CNCF / OpenSSF Stream |
|---|---|---|
| **[`CNCF-AI-AGENTS-WHITEPAPER-SECTION-ESBOM.md`](./CNCF-AI-AGENTS-WHITEPAPER-SECTION-ESBOM.md)** | Concise (~2-page) Google Doc section covering **Code-to-Cloud Entitlement Drift & Pre-Merge Capability Verification for AI Agent Workloads** (Threat, Four Controls, Empirical Measurements, Checklist, and References). | [`cncf/toc#1942`](https://github.com/cncf/toc/issues/1942) (*Cloud Native AI Security Whitepaper — AI Agents*) & [`cncf/toc#2280`](https://github.com/cncf/toc/issues/2280) (*Security Self-Assessment Drafts*) |
| **[`gemara-cnsc-esbom-controls.yaml`](./gemara-cnsc-esbom-controls.yaml)** | Machine-readable **[OpenSSF Gemara (`gemara.openssf.org`)](https://gemara.openssf.org/)** Layer 2/3 catalog (`THREAT-ESBOM-01..04` and `CNSC-ESBOM-01..05`). | [`cncf/toc#1910`](https://github.com/cncf/toc/issues/1910) (*Cloud Native Security Controls Catalog Refresh*) |
| **[`../WHITEPAPER-CNCF-TAG-SECURITY-ESBOM.md`](../WHITEPAPER-CNCF-TAG-SECURITY-ESBOM.md)** | Full 10-page standalone specification (CNSWP v2, SSCBPv2, Three-Plane Triad, and NIST SSDF v1.1 mapping). | Full specification reference |

## Normative JSON Schemas & in-toto Predicate Type

- **E-SBOM v1 JSON Schema (`esbom-v1`):** [`https://code-context-engine.github.io/schemas/esbom-v1.schema.json`](https://code-context-engine.github.io/schemas/esbom-v1.schema.json)
- **Access Request v1 JSON Schema (`cce-access-request/v1`):** [`https://code-context-engine.github.io/schemas/access-request-v1.schema.json`](https://code-context-engine.github.io/schemas/access-request-v1.schema.json)
- **in-toto Statement v1 Envelope Schema:** [`https://code-context-engine.github.io/schemas/intoto-esbom-v1.schema.json`](https://code-context-engine.github.io/schemas/intoto-esbom-v1.schema.json)
- **in-toto Predicate Type URI:** [`https://code-context-engine.github.io/attestations/esbom/v1`](https://code-context-engine.github.io/attestations/esbom/v1)

## Reproducible Conformance Vectors & Live Evidence

1. **Live Pull Request #1 Cloud API Diff (`+4 / -0` Cloud API calls with `0` package SBOM diff):** [`Code-Context-Engine/esbom-reference-demo#1`](https://github.com/Code-Context-Engine/esbom-reference-demo/pull/1)
2. **Strict Fail-Closed Policy Export Conformance Suite (`tests/strict-policy-export.sh`):** [`stackgenhq/cce-action/blob/main/tests/strict-policy-export.sh`](https://github.com/stackgenhq/cce-action/blob/main/tests/strict-policy-export.sh)
3. **in-toto Statement v1 Envelope Conformance Suite (`tests/intoto-statement.sh`):** [`stackgenhq/cce-action/blob/main/tests/intoto-statement.sh`](https://github.com/stackgenhq/cce-action/blob/main/tests/intoto-statement.sh)
4. **Three-Plane Entitlement Reconciler (`scripts/reconcile-three-planes.py`):** [`../scripts/reconcile-three-planes.py`](../scripts/reconcile-three-planes.py)
