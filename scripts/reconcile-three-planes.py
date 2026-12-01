#!/usr/bin/env python3
"""Reconcile the CNCF TAG Security Three-Plane Cloud Entitlement Triad:

  Plane A (Static E-SBOM / Derived AWS IAM Actions from source AST)
  Plane B (Granted IAM Policy in IaC: iac/granted-iam-policy.json)
  Plane C (Observed Runtime CloudTrail Actions: telemetry/cloudtrail-window.json)

Computes:
  1. Over-Privileged IAM Drift:          Plane B \\ Plane A
  2. Dormant / Cold Failover Code Paths: Plane A \\ Plane C
  3. Unmapped Wrapper or Runtime Abuse:  Plane C \\ Plane A
"""

from __future__ import annotations

import json
import os
import pathlib
import sys


def load_actions_from_iam(path: pathlib.Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    actions: set[str] = set()
    for stmt in data.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        act = stmt.get("Action", [])
        if isinstance(act, str):
            actions.add(act)
        elif isinstance(act, list):
            actions.update(act)
    return actions


def main() -> int:
    if len(sys.argv) < 5:
        print(
            "usage: reconcile-three-planes.py <plane-a-aws-iam.json> <plane-b-granted.json> <plane-c-cloudtrail.json> <out-verdict.json>",
            file=sys.stderr,
        )
        return 1

    plane_a_path = pathlib.Path(sys.argv[1])
    plane_b_path = pathlib.Path(sys.argv[2])
    plane_c_path = pathlib.Path(sys.argv[3])
    out_path = pathlib.Path(sys.argv[4])

    plane_a = sorted(load_actions_from_iam(plane_a_path))
    plane_b = sorted(load_actions_from_iam(plane_b_path))
    plane_c_data = json.loads(plane_c_path.read_text(encoding="utf-8"))
    plane_c = sorted(set(plane_c_data.get("observed_actions", [])))

    set_a, set_b, set_c = set(plane_a), set(plane_b), set(plane_c)

    over_privileged = sorted(set_b - set_a)
    dormant_failover = sorted(set_a - set_c)
    runtime_unmapped = sorted(set_c - set_a)

    verdict = {
        "schema": "cncf-three-plane-entitlement-triad/v1",
        "plane_a_static_esbom_actions": plane_a,
        "plane_b_granted_iam_actions": plane_b,
        "plane_c_runtime_observed_actions": plane_c,
        "diffs": {
            "over_privileged_iam_drift_B_minus_A": over_privileged,
            "dormant_or_failover_code_paths_A_minus_C": dormant_failover,
            "unmapped_or_anomalous_runtime_calls_C_minus_A": runtime_unmapped,
        },
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(verdict, indent=2) + "\n", encoding="utf-8")

    summary = [
        "### CNCF TAG Security: Three-Plane Entitlement Verification Triad",
        "",
        "| Plane / Set Difference | Cloud Actions | Security Interpretation |",
        "|---|---|---|",
        f"| **Plane A — Static E-SBOM (Code Intent)** | `{', '.join(plane_a)}` | Derived deterministically from source AST via `stackgenhq/cce-action@v1` |",
        f"| **Plane B — Granted Policy (IaC)** | `{', '.join(plane_b)}` | Configured in `iac/granted-iam-policy.json` |",
        f"| **Plane C — Runtime Audit (CloudTrail)** | `{', '.join(plane_c)}` | Observed over `{plane_c_data.get('observation_window_days', 30)}`d window |",
        f"| **1. Over-Privileged Drift (`B \\ A`)** | `{', '.join(over_privileged) or 'none'}` | Granted in IAM but absent from source AST — **prune from IaC role** |",
        f"| **2. Dormant / Failover Paths (`A \\ C`)** | `{', '.join(dormant_failover) or 'none'}` | Present in source AST (`verify_failover_buckets`) but cold at runtime — **do not blindly prune via CloudTrail-only CIEM** |",
        f"| **3. Unmapped / Anomalous Runtime (`C \\ A`)** | `{', '.join(runtime_unmapped) or 'none'}` | Observed at runtime but absent from Static E-SBOM — **investigate wrapper or credential misuse** |",
        "",
    ]
    md = "\n".join(summary)
    print(md)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(md)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
