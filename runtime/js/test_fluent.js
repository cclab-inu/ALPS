'use strict';
/**
 * Tests for the fluent-SDK proxy, which is how GCP and Azure
 * calls are intercepted: those SDKs expose no request hook, so selector calls
 * are recorded on the way down the chain and the operation is checked with the
 * resource they name.
 *
 * A stand-in SDK is used rather than the real one so the test asserts the
 * proxy's behaviour rather than a vendor's client construction.
 */

const assert = require('assert');
const { Verifier } = require('./alps-runtime.js');
const { Catalog } = require('./alps-catalog.js');
const { wrapFluent } = require('./alps-install.js');

const ALLOWLIST = {
  version: 1,
  vendor: 'gcp',
  entries: [
    {
      permission: 'storage.objects.create',
      resource: 'projects/_/buckets/alps-raw-prod/objects/incoming/*.json',
      resource_template: 'projects/_/buckets/${env:RAW_BUCKET}/objects/incoming/*.json',
      service: 'storage',
    },
    {
      permission: 'storage.objects.get',
      resource: 'projects/_/buckets/alps-reference-data/objects/lookup.csv',
      resource_template: 'projects/_/buckets/alps-reference-data/objects/lookup.csv',
      service: 'storage',
    },
  ],
};

/** A stand-in for `@google-cloud/storage`, with the same call shape. */
class FakeStorage {
  bucket(name) {
    return { __bucket: name, file: (key) => new FakeFile(name, key) };
  }
}
class FakeFile {
  constructor(bucket, key) {
    this.bucket = bucket;
    this.key = key;
    this.calls = [];
  }
  save(body) {
    this.calls.push(['save', body]);
    return 'saved';
  }
  download() {
    this.calls.push(['download']);
    return 'downloaded';
  }
  delete() {
    this.calls.push(['delete']);
    return 'deleted';
  }
}

const catalog = new Catalog({ catalog: require('../catalog.runtime.json') });

function makeStorage(env, mode = 'enforce') {
  const verifier = new Verifier({ allowlist: ALLOWLIST, env, mode, refreshMs: 0 });
  const methodMap = { storage: ALLOWLIST.entries.map((e) => e.permission) };
  const ctx = {
    verifier,
    vendor: 'gcp',
    service: 'storage',
    roles: [],
    permissionFor: (service, method) => {
      const verb = method.toLowerCase();
      const table = { save: 'storage.objects.create', download: 'storage.objects.get',
                      delete: 'storage.objects.delete' };
      return table[verb] || null;
    },
    resourceFor: (service, roles) =>
      catalog.resourceForVendor('gcp', service, { bucket: roles[0], object: roles[1] }),
  };
  return { storage: wrapFluent(new FakeStorage(), ctx), verifier };
}

const ENV = { RAW_BUCKET: 'alps-raw-prod' };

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

console.log('fluent SDK proxy (GCP shape)');

test('selector arguments are recorded and the operation is allowed', () => {
  const { storage } = makeStorage(ENV);
  const result = storage.bucket('alps-raw-prod').file('incoming/1.json').save('{}');
  assert.strictEqual(result, 'saved');
});

test('the same operation on another bucket is blocked', () => {
  const { storage, verifier } = makeStorage(ENV, 'monitor');
  storage.bucket('attacker-bucket').file('incoming/1.json').save('{}');
  assert.strictEqual(verifier.violations.length, 1);
  assert.strictEqual(verifier.violations[0].permission, 'storage.objects.create');
  assert.strictEqual(verifier.violations[0].reason, 'resource-not-allowed');
});

test('an object outside the extracted key pattern is blocked', () => {
  const { storage, verifier } = makeStorage(ENV, 'monitor');
  storage.bucket('alps-raw-prod').file('etc/passwd').save('x');
  assert.strictEqual(verifier.violations.length, 1);
});

test('an operation the code never performs is blocked', () => {
  const { storage, verifier } = makeStorage(ENV, 'monitor');
  storage.bucket('alps-raw-prod').file('incoming/1.json').delete();
  assert.strictEqual(verifier.violations[0].permission, 'storage.objects.delete');
  assert.strictEqual(verifier.violations[0].reason, 'permission-not-allowed');
});

test('a read of the allowlisted reference object passes', () => {
  const { storage, verifier } = makeStorage(ENV, 'monitor');
  const out = storage.bucket('alps-reference-data').file('lookup.csv').download();
  assert.strictEqual(out, 'downloaded');
  assert.strictEqual(verifier.violations.length, 0);
});

test('a changed bucket variable re-points the allowlist', () => {
  const env = Object.assign({}, ENV);
  const { storage, verifier } = makeStorage(env, 'monitor');
  env.RAW_BUCKET = 'alps-raw-prod-v2';
  storage.bucket('alps-raw-prod-v2').file('incoming/1.json').save('{}');
  assert.strictEqual(verifier.violations.length, 0, 'the newly configured bucket must be allowed');
  storage.bucket('alps-raw-prod').file('incoming/1.json').save('{}');
  assert.strictEqual(verifier.violations.length, 1, 'the previous bucket must now be denied');
});

console.log(`\n${passed} checks passed`);
