'use strict';
const AWS = require('aws-sdk');

// Clients constructed in a different module from where they are used.
module.exports = {
  dynamo: new AWS.DynamoDB.DocumentClient(),
  s3: new AWS.S3(),
  sns: new AWS.SNS(),
};
