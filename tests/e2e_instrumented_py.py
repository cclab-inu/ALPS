"""End-to-end check of the ALPS instrumented package against real boto3:
a legitimate call must reach the SDK, an abusive one must be stopped before the
request is signed and sent.
"""

import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "inst_aws_py"

os.environ.update(
    ALPS_MODE="enforce",
    AWS_REGION="ap-northeast-2",
    AWS_DEFAULT_REGION="ap-northeast-2",
    AWS_ACCESS_KEY_ID="AKIAEXAMPLE",
    AWS_SECRET_ACCESS_KEY="secret",
    # The environment the deployment sets, which the allowlist resolves against.
    ORDER_TABLE="prod-Orders",
    ARCHIVE_BUCKET="alps-archive-prod",
    ORDER_TOPIC_ARN="arn:aws:sns:ap-northeast-2:123456789012:order-events",
    ARCHIVE_QUEUE_URL="https://sqs.ap-northeast-2.amazonaws.com/123456789012/archive-queue",
    ORDER_STATE_MACHINE="arn:aws:states:ap-northeast-2:123456789012:stateMachine:order-flow",
)

sys.path.insert(0, str(PKG / "src"))
sys.path.insert(0, str(PKG / "alps"))

# Importing the instrumented handler installs the verifier on boto3.
import handler  # noqa: E402,F401

import boto3  # noqa: E402
from alps_runtime import AlpsPermissionDenied  # noqa: E402

dynamo = boto3.client("dynamodb")
s3 = boto3.client("s3")

passed = 0


def test(name, fn):
    global passed
    try:
        fn()
        passed += 1
        print(f"  ok   {name}")
    except AssertionError as e:
        print(f"  FAIL {name}: {e}")
        sys.exit(1)


def attempt(fn):
    """The check runs before the request leaves, so no network call is made."""
    try:
        fn()
        return None
    except AlpsPermissionDenied as e:
        return e
    except Exception:
        # Any other failure means the call got past the verifier.
        return None


print("instrumented boto3 package")

test(
    "a legitimate call passes the verifier",
    lambda: (lambda e: (_ for _ in ()).throw(AssertionError(str(e))) if e else None)(
        attempt(lambda: dynamo.scan(TableName="prod-Orders"))
    ),
)


def blocked(fn, permission, reason):
    e = attempt(fn)
    assert e is not None, "expected the verifier to reject the call"
    assert e.decision["permission"] == permission, e.decision["permission"]
    assert e.decision["reason"] == reason, e.decision["reason"]


test(
    "the same action on another table is blocked",
    lambda: blocked(
        lambda: dynamo.scan(TableName="prod-Customers"), "dynamodb:Scan", "resource-not-allowed"
    ),
)
test(
    "an action the code never performs is blocked",
    lambda: blocked(
        lambda: dynamo.delete_table(TableName="prod-Orders"),
        "dynamodb:DeleteTable",
        "permission-not-allowed",
    ),
)
test(
    "a scoped object key is honoured",
    lambda: (
        blocked(
            lambda: s3.put_object(Bucket="alps-archive-prod", Key="etc/passwd", Body=b"x"),
            "s3:PutObject",
            "resource-not-allowed",
        ),
        (lambda e: (_ for _ in ()).throw(AssertionError(str(e))) if e else None)(
            attempt(lambda: s3.put_object(Bucket="alps-archive-prod", Key="archive/9.json", Body=b"{}"))
        ),
    ),
)
test(
    "exfiltration to an attacker bucket is blocked",
    lambda: blocked(
        lambda: s3.put_object(Bucket="attacker-bucket", Key="a.json", Body=b"x"),
        "s3:PutObject",
        "resource-not-allowed",
    ),
)

print("post-deployment configuration change")


def config_change():
    os.environ["ORDER_TABLE"] = "prod-Orders-v2"
    # The verifier re-reads configuration at most every ALPS_REFRESH_MS (100 ms
    # by default), so the change is visible on the next check after that window.
    time.sleep(0.15)
    e = attempt(lambda: dynamo.scan(TableName="prod-Orders-v2"))
    assert e is None, f"the newly configured table must be allowed: {e}"
    time.sleep(0.15)
    e = attempt(lambda: dynamo.scan(TableName="prod-Orders"))
    assert e is not None, "the previous table must no longer be allowed"
    os.environ["ORDER_TABLE"] = "prod-Orders"


test("changing ORDER_TABLE re-points the allowlist", config_change)

print(f"\n{passed} checks passed")
