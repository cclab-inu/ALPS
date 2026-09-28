'use strict';
/**
 * ALPS in-function runtime verifier, JavaScript.
 *
 * Loads the allowlist produced by the extraction phase and checks every SDK
 * call against it before the call leaves the function.
 *
 * Post-deployment configuration changes: allowlist entries
 * carry the *unresolved* `${env:NAME}` template beside the resolved resource.
 * The template is re-resolved against the live environment on every check, so
 * changing a function's environment variable after deployment re-points the
 * allowlist at the new resource without re-running static analysis, while a
 * call to a resource that no variable names is still denied.
 */

const fs = require('fs');
const path = require('path');
const { normaliseResource } = require('./alps-catalog.js');

const MODES = new Set(['enforce', 'monitor', 'off']);
const ENV_MARKER = /\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g;

function expandTemplate(template, env) {
  if (typeof template !== 'string') return template;
  let missing = false;
  const out = template.replace(ENV_MARKER, (m, name) => {
    const v = env[name];
    if (v === undefined) {
      missing = true;
      return m;
    }
    return v;
  });
  return missing ? null : out;
}

/** Glob match supporting `*` as "any run of characters", `/` included. */
function globMatch(pattern, value) {
  if (pattern === '*' || pattern === value) return true;
  if (!pattern.includes('*')) return false;
  const rx = new RegExp(
    '^' +
      pattern
        .split('*')
        .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        .join('.*') +
      '$'
  );
  return rx.test(value);
}

class Verifier {
  constructor(options = {}) {
    this.mode = options.mode || process.env.ALPS_MODE || 'enforce';
    if (!MODES.has(this.mode)) throw new Error(`ALPS: unknown mode ${this.mode}`);
    this.env = options.env || process.env;
    this.onViolation = options.onViolation || null;
    this.violations = [];
    this.checks = 0;
    // Re-reading the environment on every call dominates the per-check cost, so
    // configuration is re-examined at most this often.  Zero means always,
    // which the configuration-change tests use.
    this.refreshMs =
      options.refreshMs !== undefined
        ? options.refreshMs
        : Number(process.env.ALPS_REFRESH_MS || 100);
    this.lastRefresh = 0;
    this.allowlistPath =
      options.allowlistPath ||
      process.env.ALPS_ALLOWLIST ||
      path.join(process.cwd(), 'allowlist.json');
    this.load(options.allowlist);
  }

  load(inline) {
    const doc = inline || JSON.parse(fs.readFileSync(this.allowlistPath, 'utf8'));
    this.vendor = doc.vendor;
    this.entries = doc.entries || [];
    this.loadedAt = Date.now();
    this.envStamp = this.stampEnv();
    this.index = this.buildIndex();
  }

  /**
   * A cheap identity for the environment the allowlist was last expanded
   * against, so that a post-deployment configuration change invalidates it.
   */
  stampEnv() {
    const names = new Set();
    for (const e of this.entries) {
      const t = e.resource_template || '';
      let m;
      const rx = new RegExp(ENV_MARKER.source, 'g');
      while ((m = rx.exec(t)) !== null) names.add(m[1]);
    }
    return [...names]
      .sort()
      .map((n) => n + '=' + (this.env[n] === undefined ? '' : this.env[n]))
      .join(' ');
  }

  buildIndex() {
    const index = new Map();
    for (const e of this.entries) {
      // The live environment wins over the value captured at build time.
      const live = expandTemplate(e.resource_template, this.env);
      let resource = live === null || live === undefined ? e.resource : live;
      // A template can expand to a fully-qualified identifier the deployment
      // supplied verbatim -- an SQS queue URL, say -- so apply the same
      // normalisation the extraction phase applied to the resolved value.
      const qualified = normaliseResource(resource, this.vendor);
      if (qualified) resource = qualified;
      if (!index.has(e.permission)) index.set(e.permission, []);
      index.get(e.permission).push(Object.assign({}, e, { effective: resource }));
    }
    return index;
  }

  /** Re-expand the allowlist when the function's configuration has changed. */
  refreshIfConfigChanged() {
    if (this.refreshMs > 0) {
      const now = Date.now();
      if (now - this.lastRefresh < this.refreshMs) return false;
      this.lastRefresh = now;
    }
    const stamp = this.stampEnv();
    if (stamp !== this.envStamp) {
      this.envStamp = stamp;
      this.index = this.buildIndex();
      return true;
    }
    return false;
  }

  check(permission, resource, context = {}) {
    this.checks += 1;
    if (this.mode === 'off') return { allowed: true, reason: 'disabled' };
    this.refreshIfConfigChanged();

    const candidates = this.index.get(permission) || [];
    for (const c of candidates) {
      if (resource === undefined || resource === null) {
        if (c.effective === '*') return { allowed: true, reason: 'action-only', entry: c };
        continue;
      }
      if (globMatch(c.effective, resource)) {
        return { allowed: true, reason: 'allowlisted', entry: c };
      }
    }

    const decision = Object.assign(
      {
        allowed: false,
        reason: candidates.length ? 'resource-not-allowed' : 'permission-not-allowed',
        permission,
        resource: resource === undefined ? null : resource,
        candidates: candidates.map((c) => c.effective),
        at: new Date().toISOString(),
      },
      context
    );
    this.violations.push(decision);
    if (this.onViolation) this.onViolation(decision);
    else console.error('[ALPS] permission abuse blocked: ' + JSON.stringify(decision));
    if (this.mode === 'enforce') {
      const err = new Error(
        `ALPS denied ${permission} on ${decision.resource} (${decision.reason})`
      );
      err.name = 'AlpsPermissionDenied';
      err.alps = decision;
      throw err;
    }
    return decision;
  }

  report() {
    return {
      mode: this.mode,
      vendor: this.vendor,
      entries: this.entries.length,
      checks: this.checks,
      violations: this.violations,
    };
  }
}

// ---------------------------------------------------------------------------
// AWS SDK instrumentation
// ---------------------------------------------------------------------------
/**
 * Wrap an aws-sdk v2 service client.  `customizeRequests` runs before the
 * request is signed and sent, which is where the operation name and its
 * parameters are both available.
 */
function guardAwsV2(client, verifier, catalog, serviceHint) {
  const service = serviceHint || catalog.serviceForClient(client);
  client.customizeRequests((req) => {
    const action = catalog.actionFor(service, req.operation);
    if (!action) return;
    const permission = catalog.iamPrefixFor(service) + ':' + action;
    const resource = catalog.resourceFor(service, req.params || {});
    verifier.check(permission, resource, { sdk: 'aws-v2', operation: req.operation });
  });
  return client;
}

/** aws-sdk v3: a middleware in the `initialize` step sees the command input. */
function guardAwsV3(client, verifier, catalog, serviceHint) {
  client.middlewareStack.add(
    (next, context) => async (args) => {
      const commandName = context.commandName || '';
      const action = commandName.replace(/Command$/, '');
      const service = serviceHint || catalog.serviceForClientName(context.clientName);
      if (service && action) {
        const permission = catalog.iamPrefixFor(service) + ':' + action;
        const resource = catalog.resourceFor(service, args.input || {});
        verifier.check(permission, resource, { sdk: 'aws-v3', operation: commandName });
      }
      return next(args);
    },
    { step: 'initialize', name: 'alpsPermissionVerifier', priority: 'high' }
  );
  return client;
}

/**
 * Generic guard for the fluent SDKs (Google Cloud, Azure).  Those express both
 * the operation and the resource through the receiver chain rather than a
 * request object, so the instrumented call site supplies them directly -- this
 * is the shape the LLM integration stage emits.
 */
function guard(verifier, permission, resource, fn) {
  verifier.check(permission, resource);
  return typeof fn === 'function' ? fn() : undefined;
}

const install = require('./alps-install.js');

module.exports = {
  Verifier,
  guardAwsV2,
  guardAwsV3,
  guard,
  globMatch,
  expandTemplate,
  installAuto: install.installAuto,
};
