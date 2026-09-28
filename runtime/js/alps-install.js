'use strict';
/**
 * Automatic installation of the ALPS verifier into a JavaScript function
 * package.
 *
 * No call site is rewritten.  Each SDK family is intercepted at the point it
 * already provides for cross-cutting concerns:
 *
 *   aws-sdk v2   every operation funnels through `Service.prototype.makeRequest`,
 *                which receives the operation name and its parameters.
 *   aws-sdk v3   every command funnels through the client's `send`.
 *   GCP / Azure  the fluent clients have no such point, so the module's exported
 *                classes are wrapped in a proxy that checks the permission a
 *                method maps to and reads the resource off the receiver chain
 *                the proxy has been recording.
 *
 * Interception is installed by hooking module loading, so it applies to clients
 * the function constructs anywhere, including in other modules.
 */

const Module = require('module');

/** Method names that select a resource rather than perform an operation. */
const SELECTOR_HINTS = [
  'bucket', 'file', 'blob', 'object', 'topic', 'subscription', 'collection', 'doc',
  'document', 'dataset', 'table', 'database', 'container', 'getContainerClient',
  'getBlobClient', 'getBlockBlobClient', 'getQueueClient', 'getTableClient',
  'createSender', 'createReceiver', 'secretPath', 'topicPath', 'queuePath',
];

function isSelector(name) {
  return SELECTOR_HINTS.includes(name);
}

/**
 * Wrap a fluent SDK object so that selector calls accumulate the resource path
 * and operation calls are checked before they run.
 */
function wrapFluent(target, ctx) {
  if (target === null || (typeof target !== 'object' && typeof target !== 'function')) {
    return target;
  }
  return new Proxy(target, {
    get(obj, prop, receiver) {
      const value = Reflect.get(obj, prop, receiver);
      if (typeof value !== 'function' || typeof prop !== 'string') return value;
      return function (...args) {
        if (isSelector(prop)) {
          const next = value.apply(obj, args);
          const roles = ctx.roles.slice();
          if (typeof args[0] === 'string') roles.push(args[0]);
          return wrapFluent(next, { ...ctx, roles });
        }
        const permission = ctx.permissionFor(ctx.service, prop);
        if (permission) {
          const roles = ctx.roles.slice();
          if (typeof args[0] === 'string') roles.push(args[0]);
          ctx.verifier.check(permission, ctx.resourceFor(ctx.service, roles), {
            sdk: ctx.vendor,
            operation: prop,
          });
        }
        return value.apply(obj, args);
      };
    },
    construct(obj, args) {
      return wrapFluent(Reflect.construct(obj, args), ctx);
    },
  });
}

/**
 * Install interception for every SDK the function loads.
 *
 * `methodMap` is `{service: [permission, ...]}` from the allowlist; a fluent
 * method is checked against the permission whose verb it matches, which keeps
 * the runtime free of the 3.5 MB build-time catalog.
 */
function installAuto(verifier, catalog, vendor, methodMap) {
  let installed = false;

  function permissionFor(service, method) {
    const candidates = (methodMap && methodMap[service]) || [];
    const verb = method.toLowerCase();
    // Prefer the permission whose last path segment the method name contains.
    let best = null;
    for (const p of candidates) {
      const tail = p.split(/[./]/).pop().toLowerCase();
      if (verb.includes(tail) || tail.includes(verb)) {
        if (!best || tail.length > best.tail.length) best = { p, tail };
      }
    }
    return best ? best.p : null;
  }

  function resourceFor(service, roles) {
    const names = {};
    const template = (catalog.doc[vendor] || {}).resource_template || {};
    const t = template[service] || '';
    const keys = [...t.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g)].map((m) => m[1]);
    keys.forEach((k, i) => {
      if (roles[i] !== undefined) names[k] = roles[i];
    });
    return catalog.resourceForVendor(vendor, service, names);
  }

  return function install() {
    if (installed) return;
    installed = true;
    const origLoad = Module._load;

    Module._load = function (request, parent, isMain) {
      const exported = origLoad.apply(this, arguments);
      try {
        if (request === 'aws-sdk') return instrumentAwsV2(exported, verifier, catalog);
        if (request.startsWith('@aws-sdk/')) {
          return instrumentAwsV3(exported, verifier, catalog, request);
        }
        if (request.startsWith('@google-cloud/') || request.startsWith('@azure/')) {
          return instrumentFluent(exported, {
            verifier,
            vendor,
            service: serviceForModule(request, vendor, catalog),
            roles: [],
            permissionFor,
            resourceFor,
          });
        }
      } catch (e) {
        // Instrumentation must never break module loading.
        console.error('[ALPS] instrumentation skipped for ' + request + ': ' + e.message);
      }
      return exported;
    };
  };
}

function serviceForModule(request, vendor, catalog) {
  const templates = (catalog.doc[vendor] || {}).resource_template || {};
  const tail = request.split('/').pop();
  if (templates[tail]) return tail;
  for (const key of Object.keys(templates)) {
    if (request.includes(key) || key.includes(tail)) return key;
  }
  return tail;
}

/** aws-sdk v2: every operation funnels through `Service.prototype.makeRequest`. */
function instrumentAwsV2(AWS, verifier, catalog) {
  if (!AWS || !AWS.Service || AWS.Service.prototype.__alpsInstrumented) return AWS;
  const original = AWS.Service.prototype.makeRequest;
  AWS.Service.prototype.makeRequest = function (operation, params, callback) {
    const service =
      catalog.serviceForClientName(this.constructor && this.constructor.name) ||
      this.serviceIdentifier;
    if (service) {
      const action = catalog.actionFor(service, operation);
      if (action) {
        verifier.check(
          catalog.iamPrefixFor(service) + ':' + action,
          catalog.resourceFor(service, params || {}),
          { sdk: 'aws-v2', operation }
        );
      }
    }
    return original.apply(this, arguments);
  };
  AWS.Service.prototype.__alpsInstrumented = true;
  return AWS;
}

/** aws-sdk v3: every command funnels through the client's `send`. */
function instrumentAwsV3(exported, verifier, catalog, request) {
  const service = catalog.serviceForV3Module
    ? catalog.serviceForV3Module(request)
    : request.replace('@aws-sdk/client-', '').replace('@aws-sdk/lib-', '');
  for (const key of Object.keys(exported)) {
    const value = exported[key];
    if (typeof value !== 'function' || !value.prototype || !value.prototype.send) continue;
    if (value.prototype.__alpsInstrumented) continue;
    const originalSend = value.prototype.send;
    value.prototype.send = function (command, ...rest) {
      const name = (command && command.constructor && command.constructor.name) || '';
      const action = catalog.actionFor(service, name);
      const svc = catalog.serviceForClientName(key) || service;
      if (action) {
        verifier.check(
          catalog.iamPrefixFor(svc) + ':' + action,
          catalog.resourceFor(svc, (command && command.input) || {}),
          { sdk: 'aws-v3', operation: name }
        );
      }
      return originalSend.call(this, command, ...rest);
    };
    value.prototype.__alpsInstrumented = true;
  }
  return exported;
}

function instrumentFluent(exported, ctx) {
  const out = {};
  let changed = false;
  for (const key of Object.keys(exported)) {
    const value = exported[key];
    if (typeof value === 'function' && /^[A-Z]/.test(key)) {
      out[key] = wrapFluent(value, ctx);
      changed = true;
    } else {
      out[key] = value;
    }
  }
  return changed ? out : exported;
}

module.exports = { installAuto, wrapFluent, instrumentAwsV2, instrumentAwsV3 };
