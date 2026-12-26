import json
from src.event_normalizer import normalize_cloudtrail_event


def test_normalize_eventbridge_cloudtrail_event():
    eb_event = {
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventTime": "2026-12-26T08:00:00Z",
            "recipientAccountId": "111122223333",
            "awsRegion": "us-east-1",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "sourceIPAddress": "198.51.100.10",
            "userAgent": "aws-cli/2.0",
            "userIdentity": {
                "arn": "arn:aws:iam::111122223333:user/demo",
                "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/app"}},
            },
            "requestParameters": {"bucketName": "scape-demo-bucket"},
        },
    }

    norm = normalize_cloudtrail_event(eb_event)
    assert norm["account_id"] == "111122223333"
    assert norm["service"] == "s3"
    assert norm["action"] == "GetObject"
    assert norm["resource"] == "scape-demo-bucket"
    assert norm["resource_type"] == "s3:bucket"
    assert norm["session_id"] == "arn:aws:iam::111122223333:role/app"
    assert norm["bytes_out"] is None


def test_normalize_sqs_wrapped_event():
    inner = {
        "detail": {
            "eventTime": "2026-12-26T08:05:00Z",
            "eventSource": "sts.amazonaws.com",
            "eventName": "GetCallerIdentity",
            "userIdentity": {"type": "IAMUser", "userName": "demo-user"},
        }
    }
    sqs_record = {"body": json.dumps(inner)}
    norm = normalize_cloudtrail_event(sqs_record)
    assert norm["action"] == "GetCallerIdentity"
    assert norm["service"] == "sts"
    assert norm["session_id"].startswith("id-")
