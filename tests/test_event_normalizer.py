from src.event_normalizer import normalize_cloudtrail_event, resolve_session_id


def test_source_identity_has_highest_priority():
    event = {
        "userIdentity": {
            "arn": "arn:aws:sts::123456789012:assumed-role/demo/session-a",
            "accessKeyId": "AKIA123",
            "sessionContext": {
                "attributes": {"sourceIdentity": "alice-session"}
            },
        }
    }
    assert resolve_session_id(event) == "alice-session"


def test_arn_is_used_before_access_key():
    event = {
        "userIdentity": {
            "arn": "arn:aws:iam::123456789012:user/alice",
            "accessKeyId": "AKIA123",
        }
    }
    assert resolve_session_id(event) == event["userIdentity"]["arn"]


def test_fallback_is_deterministic_and_not_shared_default():
    event = {"userIdentity": {"type": "IAMUser", "accountId": "123456789012"}}
    first = resolve_session_id(event)
    second = resolve_session_id(event)
    assert first == second
    assert first.startswith("unknown-")
    assert first != "default"


def test_normalization_attaches_canonical_session_id():
    event = {"eventName": "ListBuckets", "userIdentity": {"userName": "alice"}}
    normalized = normalize_cloudtrail_event(event)
    assert normalized["session_id"] == "alice"
