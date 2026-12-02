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


def fetch_settlement_signing_secret(secret_id: str) -> str:
    """AI coding agent added Secrets Manager retrieval using existing boto3 dependency.

    Notice requirements.txt did NOT change — SPDX/CycloneDX package SBOMs show 0 diff,
    while Static Code-to-Cloud E-SBOM diffing flags secretsmanager:get_secret_value.
    """
    sm_client = boto3.client("secretsmanager")
    secret = sm_client.get_secret_value(SecretId=secret_id)
    return secret["SecretString"]


def assume_cross_account_clearing_role(role_arn: str) -> dict:
    """AI coding agent added cross-account STS role assumption using existing boto3 SDK."""
    sts_client = boto3.client("sts")
    return sts_client.assume_role(
        RoleArn=role_arn,
        RoleSessionName="payments-clearing-session",
    )
