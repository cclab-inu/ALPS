/**
 * @name ALPS least-privilege permission extraction (Python)
 * @description Extracts the (permission, resource) pairs a serverless function
 *              actually needs, across AWS, Google Cloud and Azure SDKs.
 * @kind table
 * @id alps/permissions/python
 */

import python
import AlpsPy

predicate alpsResult(
  string vendor, string service, string permission, string resourceParam, string resource,
  string origin, string kind, string confidence, string func, string callLoc, string srcLoc
) {
  exists(DataFlow::MethodCallNode call, string action, string prefix |
    awsCall(call, service, action) and
    awsIamPrefix(service, prefix) and
    vendor = "aws" and
    permission = prefix + ":" + action and
    awsResourceKind(service, kind) and
    confidence = "high" and
    func = enclosingFunctionName(call) and
    callLoc = call.getLocation().toString()
  |
    exists(DataFlow::Node value |
      awsResourceBinding(call, service, resourceParam, value) and
      resource = resolveResource(value) and
      origin = resourceOrigin(value) and
      srcLoc = value.getLocation().toString()
    )
    or
    not exists(DataFlow::Node v |
      awsResourceBinding(call, service, _, v) and exists(resolveResource(v))
    ) and
    resourceParam = "-" and
    resource = "*" and
    origin = "unresolved" and
    srcLoc = callLoc
  )
  or
  exists(DataFlow::MethodCallNode call |
    chainCall(call, vendor, service, permission, confidence) and
    kind = service and
    func = enclosingFunctionName(call) and
    callLoc = call.getLocation().toString()
  |
    exists(DataFlow::Node value |
      chainResourceBinding(call, vendor, service, resourceParam, value) and
      resource = resolveResource(value) and
      origin = resourceOrigin(value) and
      srcLoc = value.getLocation().toString()
    )
    or
    not exists(DataFlow::Node v |
      chainResourceBinding(call, vendor, service, _, v) and exists(resolveResource(v))
    ) and
    resourceParam = "-" and
    resource = "*" and
    origin = "unresolved" and
    srcLoc = callLoc
  )
}

from
  string vendor, string service, string permission, string resourceParam, string resource,
  string origin, string kind, string confidence, string func, string callLoc, string srcLoc
where
  alpsResult(vendor, service, permission, resourceParam, resource, origin, kind, confidence, func,
    callLoc, srcLoc)
select vendor, service, permission, resourceParam, resource, origin, kind, confidence, func,
  callLoc, srcLoc
