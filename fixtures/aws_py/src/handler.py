import json
import os

import boto3

dynamodb = boto3.resource("dynamodb")
ddb_client = boto3.client("dynamodb")
s3 = boto3.client("s3")
sns = boto3.client("sns")
sqs = boto3.client("sqs")
secrets = boto3.client("secretsmanager")
stepfunctions = boto3.client("stepfunctions")

ORDER_TABLE = os.environ["ORDER_TABLE"]
ARCHIVE_BUCKET = os.environ.get("ARCHIVE_BUCKET")


def create_order(event, context):
    table = dynamodb.Table(ORDER_TABLE)
    table.put_item(Item=json.loads(event["body"]))
    sns.publish(TopicArn=os.environ["ORDER_TOPIC_ARN"], Message="order created")
    return {"statusCode": 201}


def list_orders(event, context):
    resp = ddb_client.scan(TableName=ORDER_TABLE)
    return {"statusCode": 200, "body": json.dumps(resp["Items"])}


def archive(event, context):
    key = "archive/{}.json".format(event["id"])
    s3.put_object(Bucket=ARCHIVE_BUCKET, Key=key, Body=json.dumps(event))
    s3.get_object(Bucket="static-assets-prod", Key="manifest.json")
    sqs.send_message(QueueUrl=os.environ["ARCHIVE_QUEUE_URL"], MessageBody="archived")


def fan_out(event, context):
    secrets.get_secret_value(SecretId="prod/payments/api-key")
    stepfunctions.start_execution(
        stateMachineArn=os.environ["ORDER_STATE_MACHINE"], input="{}"
    )
