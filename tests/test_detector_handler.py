import json

import src.scape_detector as detector


def test_sqs_batch_returns_only_failed_message_ids(monkeypatch):
    processed = []

    def fake_handle_event(message, context):
        event_name = message["detail"]["eventName"]
        if event_name == "BadAction":
            raise RuntimeError("boom")
        processed.append(event_name)

    monkeypatch.setattr(detector, "_handle_event", fake_handle_event)
    monkeypatch.setattr(detector, "_flush_writes", lambda: None)

    event = {
        "Records": [
            {
                "eventSource": "aws:sqs",
                "messageId": "ok-1",
                "body": json.dumps({"detail": {"eventName": "GoodAction"}}),
            },
            {
                "eventSource": "aws:sqs",
                "messageId": "bad-1",
                "body": json.dumps({"detail": {"eventName": "BadAction"}}),
            },
        ]
    }

    result = detector.lambda_handler(event, None)

    assert processed == ["GoodAction"]
    assert result == {"batchItemFailures": [{"itemIdentifier": "bad-1"}]}


def test_flush_writes_reraises_dynamodb_errors(monkeypatch):
    class FailingBatchWriter:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def put_item(self, Item):
            raise RuntimeError("dynamodb unavailable")

    class FakeTable:
        def batch_writer(self):
            return FailingBatchWriter()

    class FakeDynamo:
        def Table(self, name):
            return FakeTable()

    detector.boto3 = object()
    detector._dynamodb = FakeDynamo()
    detector.STATE_TABLE = "scape-state"
    detector._write_buffer = [{"session_id": "s1"}]

    try:
        detector._flush_writes()
    except RuntimeError:
        pass
    else:
        raise AssertionError("expected DynamoDB error to propagate")

    assert detector._write_buffer == [{"session_id": "s1"}]
