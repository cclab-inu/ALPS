"""Order processor: the function whose privileges are escalated in the drift case.

It needs exactly two things -- write an order to the orders table, and read the
orders back. It has no business with the customer table.
"""

import json
import os

import boto3

dynamodb = boto3.client("dynamodb")

ORDERS_TABLE = os.environ["ORDERS_TABLE"]


def create_order(event, context):
    dynamodb.put_item(
        TableName=ORDERS_TABLE,
        Item={"id": {"S": event["id"]}, "item": {"S": event["item"]}},
    )
    return {"statusCode": 201}


def get_order(event, context):
    resp = dynamodb.get_item(TableName=ORDERS_TABLE, Key={"id": {"S": event["id"]}})
    return {"statusCode": 200, "body": json.dumps(resp.get("Item", {}), default=str)}
