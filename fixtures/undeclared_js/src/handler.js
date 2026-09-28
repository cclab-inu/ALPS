'use strict';
const AWS = require('aws-sdk');

const dynamo = new AWS.DynamoDB.DocumentClient();
const s3 = new AWS.S3();

// N1  declared in serverless.yml -- must resolve
exports.read = async () =>
  dynamo.scan({ TableName: process.env.DECLARED_TABLE }).promise();

// N2  read by the code but declared nowhere -- must stay unresolved,
//     because guessing a value here would authorise the wrong table
exports.readUndeclared = async () =>
  dynamo.scan({ TableName: process.env.UNDECLARED_TABLE }).promise();

// N3  injected by the operator at deploy time, absent from every artifact
exports.archive = async () =>
  s3.putObject({ Bucket: process.env.RUNTIME_ONLY_BUCKET, Key: 'a.json', Body: '{}' }).promise();
