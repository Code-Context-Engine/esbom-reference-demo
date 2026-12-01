# Code Context Engine — Live Cloud API PR Diff & IAM Drift Demo

[![E-SBOM & Three-Plane Supply Chain Verification](https://github.com/Code-Context-Engine/esbom-reference-demo/actions/workflows/esbom-pipeline.yml/badge.svg)](https://github.com/Code-Context-Engine/esbom-reference-demo/actions/workflows/esbom-pipeline.yml)
[![GitHub Marketplace: StackGen CCE Scan](https://img.shields.io/badge/Marketplace-StackGen%20CCE%20Scan-blue?logo=github)](https://github.com/marketplace/actions/stackgen-cce-scan)

**[See Live PR #1 Cloud API Diff](https://github.com/Code-Context-Engine/esbom-reference-demo/pull/1)** · **[Code Context Engine Portal](https://code-context-engine.github.io/)** · **[StackGen CCE Scan on GitHub Marketplace](https://github.com/marketplace/actions/stackgen-cce-scan)** · **[CNCF TAG Security Proposal](https://productionnotes.dev/blog/static-code-to-cloud-entitlement-sbom-esbom-cncf-tag-security/)**

**`git diff` for Cloud API calls—catch new AWS, GCP, and Azure SDK usage on pull requests before `AccessDenied` hits staging, and stop 30-day CloudTrail pruning from deleting cold disaster-recovery code paths.**

---

## Why This Repo Exists (No Compliance Boilerplate)

1. **Catch new SDK calls on the PR before `AccessDenied` in staging:**
   Look at [`requirements.txt`](requirements.txt) (`boto3==1.35.0`, `requests==2.32.3`). On `main`, [`src/payments_service.py`](src/payments_service.py) only calls Amazon S3.
   In **[Pull Request #1](https://github.com/Code-Context-Engine/esbom-reference-demo/pull/1)**, an AI coding agent adds `secretsmanager.get_secret_value()` and `sts.assume_role()`.
   - `requirements.txt` diff: **`0 lines`** (Dependabot and package SBOMs see nothing).
   - Unit tests: mock `boto3` and pass.
   - [`stackgenhq/cce-action`](https://github.com/marketplace/actions/stackgen-cce-scan): catches both new cloud calls in 18 seconds and posts a sticky PR comment (`Cloud API surface changed: +4 / −0` with exact `file:line` links) so you update the IAM role *before* merge.
2. **Protect cold failover paths from blind CloudTrail-only IAM pruning:**
   In [`src/payments_service.py`](src/payments_service.py), `verify_failover_buckets()` (`s3:ListAllMyBuckets`) is a cold disaster-recovery check that didn't execute in our 30-day [`telemetry/cloudtrail-window.json`](telemetry/cloudtrail-window.json). A CloudTrail-only CIEM tool would delete `s3:ListAllMyBuckets` and break failover during the next outage. Diffing [`iac/granted-iam-policy.json`](iac/granted-iam-policy.json) and CloudTrail against CCE's AST inventory separates **truly dead permissions** (`iam:PassRole`, `s3:DeleteBucket` — safe to prune) from **cold failover paths** (`s3:ListAllMyBuckets` — wired in code, keep!).
3. **Honest static boundaries:**
   Static AST parsing gives you fast, local `file:line` call-site receipts and candidate actions without sending code to an LLM. It does **not** pretend to resolve runtime resource ARNs from environment variables or implicit downstream wire calls (e.g., KMS checks behind an encrypted S3 bucket)—your team still scopes resource ARNs in Terraform/IAM.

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
