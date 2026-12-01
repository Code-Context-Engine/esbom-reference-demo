# Static Code-to-Cloud Entitlement SBOMs (E-SBOMs): Pre-Merge Cloud Capability Verification and Three-Plane IAM Reconciliation

> **Concise Working Specification Draft (Vendor-Neutral / CC-BY-4.0)**  
> **Companion Reference Repository & Conformance Vectors:** [`github.com/Code-Context-Engine/esbom-reference-demo`](https://github.com/Code-Context-Engine/esbom-reference-demo) ([Live PR #1 Diff](https://github.com/Code-Context-Engine/esbom-reference-demo/pull/1))  
> **Normative Schemas & in-toto Predicate:** [`code-context-engine.github.io/attestations/esbom/v1`](https://code-context-engine.github.io/attestations/esbom/v1)

---

## 1. The Supply Chain Blind Spot: Silent Cloud Capability Drift Inside Existing SDK Dependencies

Current cloud-native software supply chain standards verify **artifact provenance** (SLSA, in-toto), **package composition** (SPDX, CycloneDX), and **vulnerability reachability** (OpenVEX). However, two operational security gaps remain between application source code and cloud infrastructure:

1. **Zero Package-SBOM Delta on Cloud Privilege Expansion (`THREAT-ESBOM-01`):** Most cloud-native services already include a multi-service cloud SDK (`boto3`, `aws-sdk-go-v2`, `@google-cloud/*`, `@azure/*`) in their baseline dependency manifest. When a pull request introduces a new high-privilege cloud API call—such as secret retrieval (`secretsmanager:GetSecretValue`), cryptographic key decryption (`kms:Decrypt`), or cross-account role assumption (`sts:AssumeRole`)—package manifests (`requirements.txt`, `go.mod`, `package.json`) do not change. Package SBOMs (SPDX, CycloneDX), OpenVEX documents, and SLSA build provenance attestations report **zero diff** while the workload's required cloud privilege boundary expands. When deployment subsequently fails with `AccessDenied`, operators under delivery pressure frequently widen the workload identity to wildcard permissions (`s3:*`, `secretsmanager:*`).
2. **Cold Failover Path Deletion via Runtime-Only Pruning (`THREAT-ESBOM-04`):** Conversely, relying solely on 30-to-90-day runtime cloud audit logs (CloudTrail-only Cloud Infrastructure Entitlement Management / CIEM) to right-size IAM policies strips disaster-recovery, regional-failover, and break-glass code paths that are present in the deployed source tree but did not execute during the observation window.

| Supply Chain Artifact | Standard | Granularity | Example Record | Detects New `sts:AssumeRole` Call in Pre-Installed SDK? |
|---|---|---|---|---|
| **Package SBOM** | SPDX / CycloneDX | Package / Module | `pkg:pypi/boto3@1.35.0` | **No** (`requirements.txt` unchanged) |
| **Vulnerability Reachability** | OpenVEX / f-SBOM | Library CVE Symbol | `urllib3.PoolManager.urlopen` | **No** (tracks CVEs, not cloud APIs) |
| **Build Provenance** | SLSA / in-toto | Build Invocation | `https://slsa.dev/provenance/v1` | **No** (attests builder, not SDK calls) |
| **IaC Policy Scan** | OPA / Checkov | Terraform / OpenTofu | `aws_iam_role_policy` allows `s3:*` | **No** (scans granted policy, not source code) |
| **Entitlement SBOM (E-SBOM)** | `esbom-v1` / `cce-access-request/v1` | Source AST Call Site | `("AWS", "sts", "assume_role")` at `src/payments_service.py:56` | **Yes** (flags newly added capability tuple on the PR) |

---

## 2. Four Controls: Application Code Proposes, Deterministic AST Code Verifies, and a Human Decides

Cloud entitlement governance MUST separate **code authoring** (application developer), **capability extraction and verification** (deterministic AST and policy code), and **blast-radius approval** (platform or security reviewer).

| Decision in the Delivery Loop | Owner | Verification Mechanism |
|---|---|---|
| **1. Author or modify application code** | Application developer | Pull request modifying source files |
| **2. Extract cloud API capability intent** | Deterministic code (tree-sitter AST + pinned lens) | Syntax-tree extraction (`esbom-v1`) with `file:line` receipts |
| **3. Detect capability expansion on a PR** | Deterministic CI (`cce diff`) | Base-vs-head E-SBOM diff (`+added / -removed` tuples), SARIF alerts, and `cce-access-request/v1` receipt |
| **4. Synthesize candidate IAM/RBAC role drafts** | Deterministic code (strict catalog mode) | Emits role draft only when all operations are `catalog_mapped`; fails closed on `sdk_inferred` guesses |
| **5. Scope target resource ARNs & approve expansion** | Human reviewer (`CODEOWNERS`) | Binds operations to specific resource ARNs/conditions in IaC and approves merge |

### Control 1: Deterministic AST Call-Site Receipts & in-toto E-SBOM Attestations (`CNSC-ESBOM-01`)
Build pipelines MUST extract cloud API call sites directly from the source-code abstract syntax tree (AST) without executing application code or requiring cloud credentials. Each detected entitlement is recorded as a normalized `(provider, resource, operation)` tuple bound to exact `file:line` evidence and an explicit provenance tier (`catalog_mapped`, `custom_lens`, or `sdk_inferred`), and packaged as a signed **[in-toto Statement v1](https://github.com/in-toto/attestation)** (`predicateType: https://code-context-engine.github.io/attestations/esbom/v1`).

### Control 2: Content-Addressed Wrapper Lens Pinning & Gate 0 Fixture Regression (`CNSC-ESBOM-02`, `03`)
Enterprise services frequently wrap cloud SDKs inside internal platform libraries. Declarative YAML mapping rules (**lenses**) that resolve internal wrappers MUST be treated as security-critical supply chain materials:
- Local and remote lenses MUST be pinned and verified by `SHA-256` digest (`--mapper-sha256`); unpinned remote lenses or digest mismatches MUST fail closed before rule evaluation.
- Changes to an organization lens MUST pass a deterministic golden-fixture regression gate (**Gate 0**) verifying zero regressed operation mappings (`regressed_count == 0`).

### Control 3: Fail-Closed Role Derivation vs. Comprehensive Evidence Inventory (`CNSC-ESBOM-04`)
Evidence inventory and automated authorization have opposite failure modes:
- **Evidence reports (`scan.json`, `esbom.json`)** MUST include all detected call sites—including heuristic `sdk_inferred` matches—with per-row `mapping_source`, `commit`, and `lens_file_sha256` provenance so human reviewers, OPA/Kyverno policies, and security self-assessments see every potential external call in a single self-contained document.
- **Automated IAM/RBAC role synthesis (`gcp-iam.yaml`, `azure-rbac.json`, `k8s-rbac.yaml`)** MUST operate in strict catalog mode (disallowing `--allow-inferred`). If any operation in a scan lacks an exact catalog mapping, role emission for that provider MUST abort or quarantine unreviewed guesses rather than publish a guessed permission into a deployable role.

### Control 4: Three-Plane Entitlement Reconciliation & Gemara Layer 4 Evaluation (`CNSC-ESBOM-05`)
Organizations SHOULD reconcile cloud entitlements across three planes of truth (`cce reconcile --esbom esbom.json --granted granted-iam.json --runtime cloudtrail.json -o triad-verdict.json`) and emit machine-readable **[OpenSSF Gemara](https://github.com/gemaraproj/go-gemara) Layer 4 `EvaluationLog` artifacts (`--format gemara-log`)**:
- **Plane A (Static E-SBOM):** Cloud API operations statically referenced in the source AST at commit $c$.
- **Plane B (Granted Policy):** Cloud IAM / Kubernetes RBAC permissions granted to the workload identity in IaC.
- **Plane C (Runtime Audit):** Cloud API operations observed in production audit logs over window $W$.

| Set Difference | Condition | Operational Meaning & Enforcement Action |
|---|---|---|
| **1. Dead Privilege** | $\text{Plane B} \setminus \text{Plane A} \neq \emptyset$ | Granted in IAM/RBAC, but **zero source lines in commit $c$ can call it**. Block at OPA/Kyverno pre-flight admission or prune from IaC. |
| **2. Cold / Failover Paths** | $\text{Plane A} \setminus \text{Plane C} \neq \emptyset$ | Present in source AST (e.g., `verify_failover_buckets()`), but did not execute in window $W$. **Do not blindly prune via runtime-only CIEM.** |
| **3. Unmapped Wrapper or Runtime Compromise** | $\text{Plane C} \setminus \text{Plane A} \neq \emptyset$ | Invoked at runtime, but **absent from the Static E-SBOM**. Indicates an unmapped dynamic wrapper (add a lens) or active credential abuse. |

---

## 3. Explicit Non-Goals (Where Static AST Analysis Stops)

To prevent static capability inventories from being over-claimed, implementations MUST document three explicit boundaries:
1. **Runtime Resource Identifiers:** When target resource ARNs (bucket names, KMS key IDs, queue URLs) are injected at runtime via environment variables, static AST analysis identifies the required *operations* (`s3:GetObject`) while IaC and human reviewers scope the target *resources*.
2. **Implicit Downstream Cloud Wire Checks:** A single client SDK call in source code (e.g., writing to a KMS-encrypted storage bucket) can trigger implicit provider-side checks (`kms:GenerateDataKey`) that do not appear in the application AST.
3. **Unmapped External Binaries:** An empty E-SBOM (`entitlement_count == 0`) is not proof that a workload uses zero cloud permissions if the process shells out to external CLI binaries or uses unmapped reflection without a lens.

---

## 4. Empirical Conformance & Reference Measurements

In our Apache-2.0 reference implementation ([`cce`](https://appcd-dev.github.io/cce/) and [`stackgenhq/cce-action`](https://github.com/stackgenhq/cce-action)) and benchmark repository ([`Code-Context-Engine/esbom-reference-demo`](https://github.com/Code-Context-Engine/esbom-reference-demo)):
- **Pre-Merge Capability Drift Detection ([PR #1](https://github.com/Code-Context-Engine/esbom-reference-demo/pull/1)):** When a feature branch adds `secretsmanager.get_secret_value()` and `sts.assume_role()` (`+4 / -0` capability tuples with `0` lines changed in `requirements.txt`), the base-vs-head AST diff gate flags the exact call sites (`src/payments_service.py:48–56`) and uploads SARIF code-scanning alerts in **18 seconds** on a standard Linux runner with zero cloud credentials.
- **Multi-Language Corpus Speed:** Deterministic `tree-sitter` AST extraction across Go, Python, Java, and JavaScript/TypeScript repositories (e.g., 313 files in `aws-samples/aws-lambda-extensions`) completes in **10–18 seconds**.
- **Fail-Closed Conformance Suite (`tests/strict-policy-export.sh` & `tests/intoto-statement.sh`):** Verifies across 10 deterministic test vectors that unverified (`sdk_inferred`) or mixed operations always abort GCP IAM and Azure RBAC role emission while preserving the complete `esbom-v1` and `https://in-toto.io/Statement/v1` evidence artifacts.

---

## 5. Practitioner Checklist

- [ ] **Diff cloud API call sites on every pull request:** Run deterministic AST capability diffing (`base` vs. `head`) in CI and require `CODEOWNERS` approval when a PR introduces new secret, key-management, IAM-mutation, or role-assumption operations.
- [ ] **Pin custom wrapper lenses by SHA-256:** Hash repository-local lenses, require explicit `--mapper-sha256` pins on remote HTTPS lenses, and gate lens modifications with golden-fixture regression tests (**Gate 0**).
- [ ] **Fail closed on automated role synthesis:** Never allow heuristic (`sdk_inferred`) permissions into generated IAM/RBAC role definitions.
- [ ] **Attach signed in-toto E-SBOM attestations to build artifacts:** Bind `esbom-v1` predicates (`https://code-context-engine.github.io/attestations/esbom/v1`) to container image digests via Sigstore / GitHub Artifact Attestations.
- [ ] **Cross-check runtime CIEM pruning against the Static E-SBOM:** Intersect Plane A (Static E-SBOM), Plane B (Granted Policy), and Plane C (Runtime Audit) so dead privileges ($\text{Plane B} \setminus \text{Plane A}$) are removed without deleting cold disaster-recovery failover paths ($\text{Plane A} \setminus \text{Plane C}$).

---

## 6. References

1. CNCF Cloud Native Security Whitepaper v2 (*Develop, Distribute, Deploy, Runtime*) and Software Supply Chain Best Practices v2 (*SSCBPv2*).
2. OpenSSF Gemara (*Governance, Risk, and Compliance Modeling Schema*): [`https://gemara.openssf.org/`](https://gemara.openssf.org/)
3. CNCF in-toto Attestation Framework Specification v1.0: [`https://github.com/in-toto/attestation`](https://github.com/in-toto/attestation)
4. Static Code-to-Cloud Entitlement SBOM (E-SBOM) Specification & Normative Schemas: [`https://code-context-engine.github.io/attestations/esbom/v1/`](https://code-context-engine.github.io/attestations/esbom/v1/) and [`https://productionnotes.dev/blog/cncf-tag-security-whitepaper-draft-static-code-to-cloud-esbom/`](https://productionnotes.dev/blog/cncf-tag-security-whitepaper-draft-static-code-to-cloud-esbom/)
5. NIST Secure Software Development Framework (SSDF) v1.1 (NIST SP 800-218): [`https://csrc.nist.gov/publications/detail/sp/800-218/final`](https://csrc.nist.gov/publications/detail/sp/800-218/final)
