"""Canonical normalization helpers for CloudTrail events.

SCAPE uses one session identity resolver everywhere so training, replay,
and the deployed detector use the same DynamoDB/session key.
"""

import hashlib
import json
from typing import Any, Dict


def resolve_session_id(event: Dict[str, Any]) -> str:
    """Return one deterministic session identifier for a CloudTrail event.

    Priority:
      1. sourceIdentity
      2. userIdentity.arn
      3. userIdentity.accessKeyId
      4. userIdentity.userName
      5. userIdentity.principalId
      6. explicit sessionId
      7. deterministic hash of userIdentity
    """
    uid = event.get("userIdentity", {})

    if isinstance(uid, dict):
        session_context = uid.get("sessionContext", {})
        if isinstance(session_context, dict):
            session_issuer = session_context.get("sessionIssuer", {})
            if isinstance(session_issuer, dict) and session_issuer.get("sourceIdentity"):
                return str(session_issuer["sourceIdentity"])

            attributes = session_context.get("attributes", {})
            if isinstance(attributes, dict) and attributes.get("sourceIdentity"):
                return str(attributes["sourceIdentity"])

        if uid.get("arn"):
            return str(uid["arn"])

        if uid.get("accessKeyId"):
            return str(uid["accessKeyId"])

        if uid.get("userName"):
            return str(uid["userName"])

        if uid.get("principalId"):
            return str(uid["principalId"])

    if event.get("sessionId"):
        return str(event["sessionId"])

    identity_blob = json.dumps(
        uid if isinstance(uid, dict) else {},
        sort_keys=True,
        default=str,
    ).encode("utf-8")
    fingerprint = hashlib.sha256(identity_blob).hexdigest()[:16]
    return f"unknown-{fingerprint}"


def normalize_cloudtrail_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Return the CloudTrail event with its canonical session_id attached."""
    normalized = dict(event)
    normalized["session_id"] = resolve_session_id(event)
    return normalized
