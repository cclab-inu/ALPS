import boto3

dynamo = boto3.resource("dynamodb")
s3 = boto3.client("s3")
sns = boto3.client("sns")
