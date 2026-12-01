# Static Code-to-Cloud Entitlement SBOM (E-SBOM) — Reference Demo

[![E-SBOM & Three-Plane Supply Chain Verification](https://github.com/Code-Context-Engine/esbom-reference-demo/actions/workflows/esbom-pipeline.yml/badge.svg)](https://github.com/Code-Context-Engine/esbom-reference-demo/actions/workflows/esbom-pipeline.yml)
[![GitHub Marketplace: StackGen CCE Scan](https://img.shields.io/badge/Marketplace-StackGen%20CCE%20Scan-blue?logo=github)](https://github.com/marketplace/actions/stackgen-cce-scan)

**[Code Context Engine Portal](https://code-context-engine.github.io/)** · **[CNCF TAG Security E-SBOM Proposal & Blog](https://productionnotes.dev/blog/static-code-to-cloud-entitlement-sbom-esbom-cncf-tag-security/)** · **[StackGen CCE Scan on GitHub Marketplace](https://github.com/marketplace/actions/stackgen-cce-scan)**

This repository is a complete, runnable reference implementation demonstrating **Static Code-to-Cloud Entitlement SBOMs (E-SBOMs)** across the **CNCF Cloud Native Security Whitepaper v2 (`Develop` → `Distribute` → `Deploy` → `Runtime`)** and **Software Supply Chain Best Practices v2 (`SSCBPv2`)** lifecycle stages using [`stackgenhq/cce-action@v1`](https://github.com/marketplace/actions/stackgen-cce-scan).

---

## Why This Demo Exists: The Package SBOM Blind Spot

Look at [`requirements.txt`](requirements.txt):

```text
boto3==1.35.0
requests==2.32.3
```

On `main`, [`src/payments_service.py`](src/payments_service.py) uses `boto3` to access Amazon S3 (`s3:ListAllMyBuckets`, `s3:GetObject`, `s3:PutObject`).

When an AI coding agent—or a pull request—adds `secretsmanager.get_secret_value()` and `sts.assume_role()` to [`src/payments_service.py`](src/payments_service.py):
- **`requirements.txt` does not change.**
- **An SPDX or CycloneDX package SBOM diff reports `0` changes.**
- **Our Static Code-to-Cloud E-SBOM pipeline immediately flags the two new Cloud API operations on the Pull Request** (see [Pull Request #1](https://github.com/Code-Context-Engine/esbom-reference-demo/pulls)).

---

## 5 Capabilities Demonstrated Live in GitHub Actions

Every push and pull request runs [`.github/workflows/esbom-pipeline.yml`](.github/workflows/esbom-pipeline.yml) and [`.github/workflows/pr-cloud-api-review.yml`](.github/workflows/pr-cloud-api-review.yml):

| # | Capability | Action / Script | What It Proves in CI |
|---|---|---|---|
| **1** | **Static Code-to-Cloud E-SBOM & Strict Policy Derivation** | `stackgenhq/cce-action@v1` | Extracts AST call sites from [`src/payments_service.py`](src/payments_service.py) into `scan.json`, `esbom.json`, and `aws-iam.json` without executing code or requiring cloud credentials. |
| **2** | **SHA-256 Content-Pinned Custom Lenses** | `.cce/platform-lens.yaml` (`lens-required: true`) | Hashes the custom lens (`lens-file-sha256`), verifies it maps `requests.get` under the `TECH_DEBT` provider, and fails closed if `lens-new-operation-count == 0`. |
| **3** | **CNCF TAG Security Three-Plane Entitlement Triad** | [`scripts/reconcile-three-planes.py`](scripts/reconcile-three-planes.py) | Compares **Plane A (Static E-SBOM)** against **Plane B ([`iac/granted-iam-policy.json`](iac/granted-iam-policy.json))** and **Plane C ([`telemetry/cloudtrail-window.json`](telemetry/cloudtrail-window.json))** and writes the drift report to the GitHub Job Summary. |
| **4** | **Commit-Pinned Access Requests & Quickstart Bundle** | `stackgenhq/cce-action/access-request@v1` & `quickstart@v1` | Emits a validated `cce-access-request/v1` artifact plus a first-run Cloud API BOM, HTML report, SARIF, and lens lockfile. |
| **5** | **Lens Gate 0 & Pull-Request Cloud API Diffs** | `stackgenhq/cce-action/lens-verify@v1` & `pr-review.yml@v1` | Verifies [`testdata/lens-fixture/candidate.yaml`](testdata/lens-fixture/candidate.yaml) against [`current.yaml`](testdata/lens-fixture/current.yaml) with zero regressions, and posts sticky Cloud API diffs + SARIF on every PR. |

---

## Live Three-Plane Reconciliation Output

In Job 1 of [`esbom-pipeline.yml`](.github/workflows/esbom-pipeline.yml), [`scripts/reconcile-three-planes.py`](scripts/reconcile-three-planes.py) reconciles the three planes defined in our CNCF TAG Security whitepaper proposal (sample output in [`examples/sample-outputs/three-plane-verdict.json`](examples/sample-outputs/three-plane-verdict.json)):

| Plane / Set Difference | Cloud Actions | Security Interpretation |
|---|---|---|
| **Plane A — Static E-SBOM (Code Intent)** | `s3:GetObject, s3:ListAllMyBuckets, s3:PutObject` | Derived deterministically from source AST via `stackgenhq/cce-action@v1` |
| **Plane B — Granted Policy (IaC)** | `iam:PassRole, s3:DeleteBucket, s3:GetObject, s3:ListAllMyBuckets, s3:PutObject` | Configured in [`iac/granted-iam-policy.json`](iac/granted-iam-policy.json) |
| **Plane C — Runtime Audit (CloudTrail)** | `s3:GetObject, s3:PutObject, sts:GetCallerIdentity` | Observed over 30d window in [`telemetry/cloudtrail-window.json`](telemetry/cloudtrail-window.json) |
| **1. Over-Privileged Drift (`B \ A`)** | `iam:PassRole, s3:DeleteBucket` | Granted in IAM but absent from source AST — **prune from IaC role** |
| **2. Dormant / Failover Paths (`A \ C`)** | `s3:ListAllMyBuckets` | Present in source AST (`verify_failover_buckets`) but cold at runtime — **do not blindly prune via CloudTrail-only CIEM** |
| **3. Unmapped / Anomalous Runtime (`C \ A`)** | `sts:GetCallerIdentity` | Observed at runtime but absent from Static E-SBOM — **investigate wrapper or credential misuse** |

---

## Repository Structure

```text
.
├── .cce/
│   └── platform-lens.yaml                 # Custom organization lens (SHA-256 pinned in CI)
├── .github/workflows/
│   ├── esbom-pipeline.yml                 # End-to-end E-SBOM, Three-Plane Triad, Access Request, Quickstart & Gate 0
│   └── pr-cloud-api-review.yml            # Sticky PR Cloud API diff comment & SARIF upload
├── examples/sample-outputs/
│   ├── scan.json                          # Sample AST call-site evidence report
│   ├── cce-access-request.json            # Sample cce-access-request/v1 artifact
│   └── three-plane-verdict.json           # Sample Three-Plane reconciliation verdict
├── iac/
│   └── granted-iam-policy.json            # Plane B: Granted IAM role policy with intentional over-privileged drift
├── scripts/
│   └── reconcile-three-planes.py          # Reconciles Plane A (E-SBOM) vs Plane B (IaC) vs Plane C (CloudTrail)
├── src/
│   └── payments_service.py                # Plane A: Python payment settlement service
├── telemetry/
│   └── cloudtrail-window.json             # Plane C: 30-day observed runtime CloudTrail actions
└── testdata/lens-fixture/                 # Golden fixture corpus for Gate 0 (cce lens verify)
```
