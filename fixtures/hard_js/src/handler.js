'use strict';
const { dynamo, s3, sns } = require('./clients');

const STAGE = process.env.STAGE;

// H1  cross-module client + env-composed table name
exports.readOrders = async () => {
  return dynamo.scan({ TableName: `${STAGE}-orders` }).promise();
};

// H2  resource name supplied by the caller's event payload -- undecidable
exports.readDynamic = async (event) => {
  return dynamo.get({ TableName: event.tableName, Key: { pk: event.pk } }).promise();
};

// H3  the client is a function parameter
async function writeThrough(client, bucket, key, body) {
  return client.putObject({ Bucket: bucket, Key: key, Body: body }).promise();
}
exports.upload = async (event) => writeThrough(s3, process.env.UPLOAD_BUCKET, 'u/1.json', '{}');

// H4  dynamic method dispatch
exports.dispatch = async (event) => {
  const op = event.readOnly ? 'query' : 'scan';
  return dynamo[op]({ TableName: `${STAGE}-orders` }).promise();
};

// H5  straightforward call, must still be found alongside the hard ones
exports.notify = async () => sns.publish({ TopicArn: process.env.ALERT_TOPIC, Message: 'x' }).promise();
