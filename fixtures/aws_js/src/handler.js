'use strict';
const AWS = require('aws-sdk');

const dynamo = new AWS.DynamoDB.DocumentClient();
const s3 = new AWS.S3();
const sns = new AWS.SNS();
const sqs = new AWS.SQS();
const lambda = new AWS.Lambda();
const secrets = new AWS.SecretsManager();
const sfn = new AWS.StepFunctions();

const constants = {
  ORDER_TABLE: process.env.ORDER_TABLE,
  ARCHIVE_BUCKET: process.env.ARCHIVE_BUCKET,
};

exports.createOrder = async (event) => {
  await dynamo.put({
    TableName: constants.ORDER_TABLE,
    Item: JSON.parse(event.body),
  }).promise();

  await sns.publish({
    TopicArn: process.env.ORDER_TOPIC_ARN,
    Message: 'order created',
  }).promise();

  return { statusCode: 201 };
};

exports.listOrders = async () => {
  const data = await dynamo.query({
    TableName: process.env.ORDER_TABLE,
    KeyConditionExpression: 'pk = :pk',
  }).promise();
  return { statusCode: 200, body: JSON.stringify(data.Items) };
};

exports.archive = async (event) => {
  const key = `archive/${event.id}.json`;
  await s3.putObject({
    Bucket: constants.ARCHIVE_BUCKET,
    Key: key,
    Body: JSON.stringify(event),
  }).promise();

  await s3.getObject({ Bucket: 'static-assets-prod', Key: 'manifest.json' }).promise();

  await sqs.sendMessage({
    QueueUrl: process.env.ARCHIVE_QUEUE_URL,
    MessageBody: 'archived',
  }).promise();
};

exports.fanOut = async () => {
  const params = { FunctionName: process.env.WORKER_FUNCTION, InvocationType: 'Event' };
  await lambda.invoke(params).promise();

  await secrets.getSecretValue({ SecretId: 'prod/payments/api-key' }).promise();

  await sfn.startExecution({
    stateMachineArn: process.env.ORDER_STATE_MACHINE,
    input: '{}',
  }).promise();
};
