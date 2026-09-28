'use strict';
/**
 * Runtime half of the ALPS catalog (JavaScript).
 *
 * The build-time catalog is 3.5 MB and does not ship with the function.  At
 * runtime the API action is recoverable from the SDK operation name by
 * convention, so only the IAM prefixes, resource parameters and resource
 * templates travel with the deployment package.
 */

const fs = require('fs');
const path = require('path');

const SQS_URL = /^https?:\/\/sqs\.([\w-]+)\.amazonaws\.com\/(\d+)\/(.+)$/;
const PLACEHOLDER = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

class Catalog {
  constructor(options = {}) {
    const file =
      options.catalogPath ||
      process.env.ALPS_CATALOG ||
      path.join(__dirname, '..', 'catalog.runtime.json');
    this.doc = options.catalog || JSON.parse(fs.readFileSync(file, 'utf8'));
    this.account = options.accountId || process.env.ALPS_ACCOUNT_ID || '*';
    this.region = options.region || process.env.AWS_REGION || process.env.ALPS_REGION || '*';
    this.context = options.context || {};
  }

  /** aws-sdk v2 `putItem` and v3 `PutItemCommand` both denote `PutItem`. */
  actionFor(service, operation) {
    if (!operation) return null;
    const bare = operation.replace(/Command$/, '');
    return bare.charAt(0).toUpperCase() + bare.slice(1);
  }

  iamPrefixFor(service) {
    return (this.doc.aws.iam_prefix || {})[service] || service;
  }

  /** Recover the catalog service key from an instantiated aws-sdk v2 client. */
  serviceForClient(client) {
    const name =
      (client && client.constructor && client.constructor.name) ||
      (client && client.serviceIdentifier) ||
      '';
    return this.serviceForClientName(name);
  }

  serviceForClientName(name) {
    if (!name) return null;
    const aliases = this.doc.aws.client_aliases || {};
    if (aliases[name]) return aliases[name];
    const bare = name.replace(/Client$/, '');
    if (aliases[bare]) return aliases[bare];
    const lower = bare.toLowerCase();
    return this.doc.aws.iam_prefix[lower] ? lower : null;
  }

  /**
   * Build the resource identifier an AWS request targets, from the same
   * parameter names and ARN template the static phase used -- so a runtime
   * decision is comparable to the allowlist entry byte for byte.
   */
  resourceFor(service, params) {
    const meta = (this.doc.aws.resources || {})[service];
    if (!meta || !meta.params || meta.params.length === 0) return null;

    const bound = {};
    for (const name of meta.params) {
      const raw = params[name];
      if (typeof raw === 'string') bound[name] = raw;
      else if (Array.isArray(raw) && typeof raw[0] === 'string') bound[name] = raw[0];
    }
    const values = Object.keys(bound);
    if (values.length === 0) return null;

    if (values.length === 1) {
      const qualified = normaliseResource(bound[values[0]], 'aws');
      if (qualified) return qualified;
    }

    const known = Object.assign({ account: this.account, region: this.region }, this.context, bound);
    return meta.arn.replace(PLACEHOLDER, (m, key) =>
      known[key] === undefined ? '*' : known[key]
    );
  }

  /** GCP / Azure resource names, built from the roles the call site supplies. */
  resourceForVendor(vendor, service, roles) {
    const templates = (this.doc[vendor] || {}).resource_template || {};
    const template = templates[service];
    if (!template) return null;
    const known = Object.assign({}, this.context, roles);
    return template.replace(PLACEHOLDER, (m, key) =>
      known[key] === undefined ? '*' : known[key]
    );
  }
}

/**
 * Deployment configuration usually hands the function a fully-qualified
 * identifier (an SNS topic ARN, an SQS queue URL) rather than the bare name
 * the ARN template expects; mirror the build-time normalisation exactly.
 */
function normaliseResource(value, vendor) {
  if (typeof value !== 'string') return null;
  if (vendor === 'aws') {
    if (value.startsWith('arn:')) return value;
    const m = SQS_URL.exec(value);
    if (m) return `arn:aws:sqs:${m[1]}:${m[2]}:${m[3]}`;
  } else if (vendor === 'gcp') {
    if (value.startsWith('projects/') || value.startsWith('//')) return value;
  } else if (vendor === 'azure') {
    if (value.startsWith('/subscriptions/')) return value;
  }
  return null;
}

module.exports = { Catalog, normaliseResource };
