'use strict';
const { DynamoDBClient } = require('@aws-sdk/client-dynamodb');
const { S3Client, GetObjectCommand } = require('@aws-sdk/client-s3');
const { DynamoDBDocumentClient, ScanCommand } = require('@aws-sdk/lib-dynamodb');

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const s3 = new S3Client({});

exports.report = async () => {
  await ddb.send(new ScanCommand({ TableName: process.env.REPORT_TABLE }));
  await s3.send(new GetObjectCommand({ Bucket: process.env.REPORT_BUCKET, Key: 'daily.csv' }));
};
