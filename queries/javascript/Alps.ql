/**
 * @name ALPS least-privilege permission extraction (JavaScript)
 * @description Extracts the (permission, resource) pairs a serverless function
 *              actually needs, across AWS, Google Cloud and Azure SDKs.
 * @kind table
 * @id alps/permissions/javascript
 */

import javascript
import AlpsJs

/**
 * One extracted permission requirement.
 *
 * `resourceParam` is the request-parameter name (AWS) or the resource role
 * (GCP/Azure); `resource` is the identifier ALPS recovered for it, which may
 * still contain `${env:NAME}` markers for the environment-aware allowlist stage
 * to resolve.
 *
 * The three extraction shapes are separate predicates rather than one large
 * disjunction: sharing eleven output columns across the branches led the
 * optimiser to a join plan two orders of magnitude slower than evaluating each
 * branch on its own.
 */
pragma[nomagic]
private predicate awsV2Result(
  string vendor, string service, string permission, string resourceParam, string resource,
  string origin, string kind, string confidence, string func, string callLoc, string srcLoc
) {
  exists(DataFlow::CallNode call, string action, DataFlow::Node request, string prefix |
    awsV2Call(call, service, action, request) and
    awsIamPrefix(service, prefix) and
    vendor = "aws" and
    permission = prefix + ":" + action and
    awsResourceKind(service, kind) and
    confidence = "high" and
    func = enclosingFunctionName(call.asExpr()) and
    callLoc = call.asExpr().getLocation().toString()
  |
    exists(Expr value |
      awsResourceBinding(request, service, resourceParam, value) and
      resource = resolveResource(value) and
      origin = resourceOrigin(value) and
      srcLoc = value.getLocation().toString()
    )
    or
    // Action-level only: no resource parameter could be bound.
    not exists(Expr v | awsResourceBinding(request, service, _, v) and exists(resolveResource(v))) and
    resourceParam = "-" and
    resource = "*" and
    origin = "unresolved" and
    srcLoc = callLoc
  )
}

pragma[nomagic]
private predicate awsV3Result(
  string vendor, string service, string permission, string resourceParam, string resource,
  string origin, string kind, string confidence, string func, string callLoc, string srcLoc
) {
  exists(DataFlow::NewNode cmd, string action, DataFlow::Node request, string prefix |
    awsV3Call(cmd, service, action, request) and
    awsIamPrefix(service, prefix) and
    vendor = "aws" and
    permission = prefix + ":" + action and
    awsResourceKind(service, kind) and
    confidence = "high" and
    func = enclosingFunctionName(cmd.asExpr()) and
    callLoc = cmd.asExpr().getLocation().toString()
  |
    exists(Expr value |
      awsResourceBinding(request, service, resourceParam, value) and
      resource = resolveResource(value) and
      origin = resourceOrigin(value) and
      srcLoc = value.getLocation().toString()
    )
    or
    not exists(Expr v | awsResourceBinding(request, service, _, v) and exists(resolveResource(v))) and
    resourceParam = "-" and
    resource = "*" and
    origin = "unresolved" and
    srcLoc = callLoc
  )
}

pragma[nomagic]
private predicate chainResult(
  string vendor, string service, string permission, string resourceParam, string resource,
  string origin, string kind, string confidence, string func, string callLoc, string srcLoc
) {
  exists(MethodCallExpr call |
    chainCall(call, vendor, service, permission, confidence) and
    kind = service and
    func = enclosingFunctionName(call) and
    callLoc = call.getLocation().toString()
  |
    exists(Expr value |
      chainResourceBinding(call, vendor, service, resourceParam, value) and
      resource = resolveResource(value) and
      origin = resourceOrigin(value) and
      srcLoc = value.getLocation().toString()
    )
    or
    not exists(Expr v |
      chainResourceBinding(call, vendor, service, _, v) and exists(resolveResource(v))
    ) and
    resourceParam = "-" and
    resource = "*" and
    origin = "unresolved" and
    srcLoc = callLoc
  )
}

predicate alpsResult(
  string vendor, string service, string permission, string resourceParam, string resource,
  string origin, string kind, string confidence, string func, string callLoc, string srcLoc
) {
  awsV2Result(vendor, service, permission, resourceParam, resource, origin, kind, confidence,
    func, callLoc, srcLoc)
  or
  awsV3Result(vendor, service, permission, resourceParam, resource, origin, kind, confidence,
    func, callLoc, srcLoc)
  or
  chainResult(vendor, service, permission, resourceParam, resource, origin, kind, confidence,
    func, callLoc, srcLoc)
}

from
  string vendor, string service, string permission, string resourceParam, string resource,
  string origin, string kind, string confidence, string func, string callLoc, string srcLoc
where
  alpsResult(vendor, service, permission, resourceParam, resource, origin, kind, confidence, func,
    callLoc, srcLoc)
select vendor, service, permission, resourceParam, resource, origin, kind, confidence, func,
  callLoc, srcLoc
