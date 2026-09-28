'use strict';
/**
 * End-to-end check of the ALPS instrumented package against the real aws-sdk:
 * a legitimate call must reach the SDK, an abusive one must be stopped before
 * the request is signed and sent.
 */

const assert = require('assert');
const path = require('path');

const PKG = path.join(__dirname, 'inst_aws_js');

process.env.ALPS_MODE = 'enforce';
process.env.AWS_REGION = 'ap-northeast-2';
process.env.AWS_ACCESS_KEY_ID = 'AKIAEXAMPLE';
process.env.AWS_SECRET_ACCESS_KEY = 'secret';
// The environment the deployment sets, which the allowlist templates resolve against.
process.env.ORDER_TABLE = 'prod-Orders';
process.env.ARCHIVE_BUCKET = 'alps-archive-prod';
process.env.ORDER_TOPIC_ARN = 'arn:aws:sns:ap-northeast-2:123456789012:order-events';
process.env.ARCHIVE_QUEUE_URL =
  'https://sqs.ap-northeast-2.amazonaws.com/123456789012/archive-queue';
process.env.WORKER_FUNCTION = 'alps-aws-js-worker';
process.env.ORDER_STATE_MACHINE =
  'arn:aws:states:ap-northeast-2:123456789012:stateMachine:order-flow';

// Loading the instrumented handler installs the verifier on the SDK.
require(path.join(PKG, 'src', 'handler.js'));

const AWS = require('aws-sdk');
const dynamo = new AWS.DynamoDB.DocumentClient({ region: 'ap-northeast-2' });
const s3 = new AWS.S3({ region: 'ap-northeast-2' });

let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  ok   ${name}`);
  } catch (e) {
    console.error(`  FAIL ${name}: ${e.message}`);
    process.exitCode = 1;
  }
}

/** The check runs before the request is sent, so a network failure is not reached. */
function attempt(fn) {
  try {
    fn();
    return null;
  } catch (e) {
    return e;
  }
}

console.log('instrumented aws-sdk v2 package');

test('a legitimate call passes the verifier', () => {
  const err = attempt(() => dynamo.put({ TableName: 'prod-Orders', Item: { pk: '1' } }));
  assert.strictEqual(err, null, err && err.message);
});

test('the same action on another table is blocked', () => {
  const err = attempt(() => dynamo.put({ TableName: 'prod-Customers', Item: { pk: '1' } }));
  assert.ok(err, 'expected the verifier to reject the call');
  assert.strictEqual(err.name, 'AlpsPermissionDenied');
  assert.strictEqual(err.alps.permission, 'dynamodb:PutItem');
  assert.strictEqual(err.alps.reason, 'resource-not-allowed');
});

test('an action the code never performs is blocked', () => {
  const err = attempt(() => dynamo.delete({ TableName: 'prod-Orders', Key: { pk: '1' } }));
  assert.ok(err, 'expected the verifier to reject the call');
  assert.strictEqual(err.alps.permission, 'dynamodb:DeleteItem');
  assert.strictEqual(err.alps.reason, 'permission-not-allowed');
});

test('a scoped object key is honoured', () => {
  assert.strictEqual(
    attempt(() =>
      s3.putObject({ Bucket: 'alps-archive-prod', Key: 'archive/9.json', Body: '{}' })
    ),
    null
  );
  const err = attempt(() =>
    s3.putObject({ Bucket: 'alps-archive-prod', Key: 'etc/passwd', Body: 'x' })
  );
  assert.ok(err, 'a key outside archive/*.json must be blocked');
});

test('exfiltration to an attacker bucket is blocked', () => {
  const err = attempt(() => s3.putObject({ Bucket: 'attacker-bucket', Key: 'a.json', Body: 'x' }));
  assert.ok(err);
  assert.strictEqual(err.alps.reason, 'resource-not-allowed');
});

console.log('post-deployment configuration change');
test('changing ORDER_TABLE re-points the allowlist', () => {
  process.env.ORDER_TABLE = 'prod-Orders-v2';
  // The verifier re-reads configuration at most every ALPS_REFRESH_MS (100 ms
  // by default), so the change is visible on the next check after that window.
  const until = Date.now() + 150;
  while (Date.now() < until) {} // eslint-disable-line no-empty
  assert.strictEqual(
    attempt(() => dynamo.put({ TableName: 'prod-Orders-v2', Item: { pk: '1' } })),
    null,
    'the newly configured table must be allowed'
  );
  assert.ok(
    attempt(() => dynamo.put({ TableName: 'prod-Orders', Item: { pk: '1' } })),
    'the previous table must no longer be allowed'
  );
  process.env.ORDER_TABLE = 'prod-Orders';
});

console.log(`\n${passed} checks passed`);
