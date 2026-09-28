'use strict';
/**
 * Tests for the JavaScript runtime verifier, including the
 * post-deployment configuration-change and privilege-drift behaviour.
 */

const assert = require('assert');
const path = require('path');
const { Verifier, globMatch, expandTemplate } = require('./alps-runtime.js');
const { Catalog, normaliseResource } = require('./alps-catalog.js');

const ALLOWLIST = {
  version: 1,
  vendor: 'aws',
  entries: [
    {
      permission: 'dynamodb:PutItem',
      resource: 'arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders',
      resource_template: 'arn:aws:dynamodb:ap-northeast-2:123456789012:table/${env:ORDER_TABLE}',
      service: 'dynamodb',
    },
    {
      permission: 's3:PutObject',
      resource: 'arn:aws:s3:::alps-archive-prod/archive/*.json',
      resource_template: 'arn:aws:s3:::${env:ARCHIVE_BUCKET}/archive/*.json',
      service: 's3',
    },
    {
      permission: 'sns:Publish',
      resource: 'arn:aws:sns:ap-northeast-2:123456789012:order-events',
      resource_template: 'arn:aws:sns:ap-northeast-2:123456789012:order-events',
      service: 'sns',
    },
  ],
};

const BASE_ENV = { ORDER_TABLE: 'prod-Orders', ARCHIVE_BUCKET: 'alps-archive-prod' };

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

console.log('glob / template');
test('exact and wildcard matching', () => {
  assert.strictEqual(globMatch('*', 'anything'), true);
  assert.strictEqual(globMatch('arn:aws:s3:::b/a/*.json', 'arn:aws:s3:::b/a/1.json'), true);
  assert.strictEqual(globMatch('arn:aws:s3:::b/a/*.json', 'arn:aws:s3:::b/a/1.txt'), false);
  assert.strictEqual(globMatch('arn:aws:s3:::b/x', 'arn:aws:s3:::b/y'), false);
});
test('template expansion reports missing variables', () => {
  assert.strictEqual(expandTemplate('t/${env:A}', { A: 'v' }), 't/v');
  assert.strictEqual(expandTemplate('t/${env:A}', {}), null);
});

console.log('verifier decisions');
test('allowlisted call is permitted', () => {
  const v = new Verifier({ allowlist: ALLOWLIST, env: BASE_ENV });
  const d = v.check(
    'dynamodb:PutItem',
    'arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders'
  );
  assert.strictEqual(d.allowed, true);
});
test('same action on a different table is denied', () => {
  const v = new Verifier({ allowlist: ALLOWLIST, env: BASE_ENV });
  assert.throws(
    () =>
      v.check(
        'dynamodb:PutItem',
        'arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Customers'
      ),
    /AlpsPermissionDenied|denied/
  );
  assert.strictEqual(v.violations[0].reason, 'resource-not-allowed');
});
test('an action the code never performs is denied', () => {
  const v = new Verifier({ allowlist: ALLOWLIST, env: BASE_ENV });
  assert.throws(() => v.check('dynamodb:DeleteTable', 'arn:aws:dynamodb:*:*:table/prod-Orders'));
  assert.strictEqual(v.violations[0].reason, 'permission-not-allowed');
});
test('monitor mode records without throwing', () => {
  const seen = [];
  const v = new Verifier({
    allowlist: ALLOWLIST,
    env: BASE_ENV,
    mode: 'monitor',
    onViolation: (d) => seen.push(d),
  });
  const d = v.check('s3:DeleteObject', 'arn:aws:s3:::alps-archive-prod/archive/1.json');
  assert.strictEqual(d.allowed, false);
  assert.strictEqual(seen.length, 1);
});
test('object-key wildcard from the extracted template is honoured', () => {
  const v = new Verifier({ allowlist: ALLOWLIST, env: BASE_ENV });
  assert.strictEqual(
    v.check('s3:PutObject', 'arn:aws:s3:::alps-archive-prod/archive/42.json').allowed,
    true
  );
  assert.throws(() => v.check('s3:PutObject', 'arn:aws:s3:::other-bucket/archive/42.json'));
});

console.log('post-deployment configuration change');
test('changing an env var re-points the allowlist', () => {
  const env = Object.assign({}, BASE_ENV);
  const v = new Verifier({ allowlist: ALLOWLIST, env, refreshMs: 0 });
  assert.strictEqual(
    v.check('dynamodb:PutItem', 'arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders')
      .allowed,
    true
  );

  env.ORDER_TABLE = 'prod-Orders-v2';
  assert.strictEqual(
    v.check('dynamodb:PutItem', 'arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders-v2')
      .allowed,
    true,
    'the new table named by the changed configuration must be allowed'
  );
  assert.throws(
    () =>
      v.check(
        'dynamodb:PutItem',
        'arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders'
      ),
    /denied/,
    'the old table is no longer named by any variable and must be denied'
  );
});
test('an unset variable falls back to the build-time resource', () => {
  const v = new Verifier({ allowlist: ALLOWLIST, env: {} });
  assert.strictEqual(
    v.check('dynamodb:PutItem', 'arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders')
      .allowed,
    true
  );
});

console.log('catalog');
test('action recovery follows the SDK naming convention', () => {
  const c = new Catalog({ catalog: require('../catalog.runtime.json') });
  assert.strictEqual(c.actionFor('dynamodb', 'putItem'), 'PutItem');
  assert.strictEqual(c.actionFor('dynamodb', 'PutItemCommand'), 'PutItem');
  assert.strictEqual(c.iamPrefixFor('stepfunctions'), 'states');
  assert.strictEqual(c.iamPrefixFor('cloudwatchlogs'), 'logs');
});
test('resource construction matches the static phase', () => {
  const c = new Catalog({
    catalog: require('../catalog.runtime.json'),
    accountId: '123456789012',
    region: 'ap-northeast-2',
  });
  assert.strictEqual(
    c.resourceFor('dynamodb', { TableName: 'prod-Orders' }),
    'arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders'
  );
  assert.strictEqual(
    c.resourceFor('s3', { Bucket: 'b', Key: 'archive/1.json' }),
    'arn:aws:s3:::b/archive/1.json'
  );
  assert.strictEqual(
    c.resourceFor('sqs', {
      QueueUrl: 'https://sqs.ap-northeast-2.amazonaws.com/123456789012/archive-queue',
    }),
    'arn:aws:sqs:ap-northeast-2:123456789012:archive-queue'
  );
  assert.strictEqual(c.serviceForClientName('DynamoDBClient'), 'dynamodb');
  assert.strictEqual(normaliseResource('arn:aws:sns:r:a:t', 'aws'), 'arn:aws:sns:r:a:t');
});
test('gcp and azure resource names are built from roles', () => {
  const c = new Catalog({ catalog: require('../catalog.runtime.json'), context: { project: 'p' } });
  assert.strictEqual(
    c.resourceForVendor('gcp', 'storage', { bucket: 'b', object: 'o.json' }),
    'projects/_/buckets/b/objects/o.json'
  );
  assert.ok(
    c.resourceForVendor('azure', 'storage-blob', { container: 'c', blob: 'b' }).endsWith(
      'containers/c/blobs/b'
    )
  );
});

console.log(`\n${passed} checks passed`);
