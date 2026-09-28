import os

from clients import dynamo, s3, sns

STAGE = os.environ["STAGE"]


# H1  cross-module client + env-composed table name
def read_orders(event, context):
    return dynamo.Table("{}-orders".format(STAGE)).scan()


# H2  resource name supplied by the caller's event payload -- undecidable
def read_dynamic(event, context):
    return dynamo.Table(event["tableName"]).get_item(Key={"pk": event["pk"]})


# H3  the client is a function parameter
def write_through(client, bucket, key, body):
    return client.put_object(Bucket=bucket, Key=key, Body=body)


def upload(event, context):
    return write_through(s3, os.environ["UPLOAD_BUCKET"], "u/1.json", "{}")


# H4  dynamic method dispatch
def dispatch(event, context):
    op = "query" if event.get("readOnly") else "scan"
    return getattr(dynamo.Table("{}-orders".format(STAGE)), op)()


# H5  straightforward call, must still be found alongside the hard ones
def notify(event, context):
    return sns.publish(TopicArn=os.environ["ALERT_TOPIC"], Message="x")
