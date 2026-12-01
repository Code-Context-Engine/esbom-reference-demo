"""Payment settlement microservice demonstrating Static Code-to-Cloud E-SBOM extraction.

Baseline operations on main:
- AWS S3: list_buckets (failover recovery probe), get_object, put_object
- TECH_DEBT (mapped via .cce/platform-lens.yaml): requests.get
"""

import boto3
import requests


def verify_failover_buckets() -> list[str]:
    """Cold disaster-recovery path: verifies standby buckets exist.

    Note: In normal 30-day production windows, this function is rarely invoked
    at runtime (Plane A \\ Plane C > 0), illustrating why CloudTrail-only CIEM
    pruning would break disaster-recovery failover without a Static E-SBOM.
    """
    s3_client = boto3.client("s3")
    response = s3_client.list_buckets()
    return [bucket["Name"] for bucket in response.get("Buckets", [])]


def load_settlement_batch(bucket: str, key: str) -> bytes:
    """Read an incoming settlement batch from Amazon S3."""
    s3_client = boto3.client("s3")
    obj = s3_client.get_object(Bucket=bucket, Key=key)
    return obj["Body"].read()


def write_settlement_receipt(bucket: str, key: str, payload: bytes) -> None:
    """Write a reconciled settlement receipt to Amazon S3."""
    s3_client = boto3.client("s3")
    s3_client.put_object(Bucket=bucket, Key=key, Body=payload)


def check_legacy_fx_rate(endpoint_url: str) -> int:
    """Legacy synchronous HTTP client call tracked via .cce/platform-lens.yaml."""
    return requests.get(endpoint_url, timeout=5).status_code
