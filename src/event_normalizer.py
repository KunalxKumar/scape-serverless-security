"""Canonical CloudTrail event normalizer shared by training, replay, and Lambda production."""

import hashlib
import json
from typing import Any, Dict, Optional


def _extract_resource(event_source: str, params: Dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
    if not isinstance(params, dict):
        return None, None
    key_map = (
        ("bucketName", "s3:bucket"),
        ("tableName", "dynamodb:table"),
        ("functionName", "lambda:function"),
        ("logGroupName", "logs:group"),
        ("userName", "iam:user"),
        ("roleName", "iam:role"),
        ("keyId", "kms:key"),
    )
    for key, rtype in key_map:
        val = params.get(key)
        if val:
            return str(val), rtype
    resources = params.get("resources")
    if isinstance(resources, list) and resources and isinstance(resources[0], dict):
        return resources[0].get("ARN"), resources[0].get("type")
    return None, event_source.split(".")[0] if event_source else None


def _extract_session_id(identity: Dict[str, Any]) -> str:
    session_ctx = identity.get("sessionContext") or {}
    issuer = session_ctx.get("sessionIssuer") or {}
    if issuer.get("arn"):
        return str(issuer["arn"])
    if identity.get("sessionId"):
        return str(identity["sessionId"])
    if identity.get("accessKeyId"):
        return str(identity["accessKeyId"])
    blob = json.dumps(identity, sort_keys=True, default=str).encode("utf-8")
    return f"id-{hashlib.sha256(blob).hexdigest()[:16]}"


def unwrap_cloudtrail_event(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    """Unwrap an EventBridge envelope (or SQS-wrapped EventBridge body) to the CloudTrail detail dict."""
    if isinstance(raw_event, dict) and "body" in raw_event and isinstance(raw_event["body"], str):
        parsed = json.loads(raw_event["body"])
        return parsed.get("detail", parsed) if isinstance(parsed, dict) else raw_event
    if isinstance(raw_event, dict) and isinstance(raw_event.get("detail"), dict):
        return raw_event["detail"]
    return raw_event


def normalize_cloudtrail_event(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a raw CloudTrail / EventBridge / SQS record into the canonical SCAPE schema."""
    ct = unwrap_cloudtrail_event(raw_event)
    identity = ct.get("userIdentity") or {}
    params = ct.get("requestParameters") or {}
    event_source = ct.get("eventSource", "")
    service = event_source.split(".")[0] if event_source else ""
    resource, resource_type = _extract_resource(event_source, params)

    bytes_out = None
    resp = ct.get("responseElements") or {}
    if isinstance(resp, dict) and isinstance(resp.get("bytesTransferredOut"), (int, float)):
        bytes_out = resp["bytesTransferredOut"]

    return {
        "timestamp": ct.get("eventTime", ""),
        "account_id": ct.get("recipientAccountId") or identity.get("accountId", ""),
        "region": ct.get("awsRegion", ""),
        "principal": identity.get("arn") or identity.get("userName") or identity.get("principalId", ""),
        "session_id": _extract_session_id(identity),
        "service": service,
        "action": ct.get("eventName", "Unknown"),
        "resource": resource,
        "resource_type": resource_type,
        "source_ip": ct.get("sourceIPAddress", ""),
        "user_agent": ct.get("userAgent", ""),
        "bytes_out": bytes_out,
    }
