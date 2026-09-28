/**
 * ALPS least-privilege extraction library for JavaScript / TypeScript.
 *
 * Two extraction models are supported, matching how the three vendors shape
 * their SDKs:
 *
 *   named_param     AWS.  `client.scan({ TableName: T })` -- the resource
 *                   identifier is a named property of the request object
 *                   (or of an `<Action>Command` constructor argument in v3).
 *   receiver_chain  GCP and Azure.  `storage.bucket(B).file(K).download()` --
 *                   the resource identifier is an argument of a *selector*
 *                   call further up the receiver chain.
 */

import javascript
import semmle.javascript.dataflow.DataFlow
import semmle.javascript.ApiGraphs
import AlpsCatalog

// ---------------------------------------------------------------------------
// Resource value resolution (shared by both models)
// ---------------------------------------------------------------------------
/** Holds if `e` denotes `process.env`. */
predicate isProcessEnv(Expr e) {
  exists(DotExpr de |
    de = e and de.getPropertyName() = "env" and de.getBase().(VarAccess).getName() = "process"
  )
}

/** Holds if `e` reads the environment variable `name`. */
predicate envRead(Expr e, string name) {
  exists(DotExpr de | de = e and isProcessEnv(de.getBase()) and name = de.getPropertyName())
  or
  exists(IndexExpr ie |
    ie = e and isProcessEnv(ie.getBase()) and name = ie.getIndex().(StringLiteral).getValue()
  )
}

/** `e` itself, plus any expression it has a local data-flow source in. */
private Expr localSourceExpr(Expr e) {
  result = e
  or
  exists(DataFlow::SourceNode s |
    s = DataFlow::valueNode(e).getALocalSource() and result = s.asExpr()
  )
}

/** A resource token that does not recurse through template literals. */
private string flatResource(Expr e) {
  exists(Expr src | src = localSourceExpr(e) |
    result = src.(StringLiteral).getValue()
    or
    exists(string n | envRead(src, n) and result = "${env:" + n + "}")
  )
}

/** Resolve `constants.TABLE_NAME` through a locally-defined object literal. */
private string objectPropertyResource(Expr e) {
  exists(DotExpr de, ObjectExpr obj, Property p |
    de = e and
    obj = localSourceExpr(de.getBase()) and
    p = obj.getPropertyByName(de.getPropertyName()) and
    result = flatResource(p.getInit())
  )
}

private string templatePart(Expr e) {
  result = e.(TemplateElement).getRawValue()
  or
  not e instanceof TemplateElement and
  (
    result = flatResource(e)
    or
    result = objectPropertyResource(e)
    or
    not exists(flatResource(e)) and not exists(objectPropertyResource(e)) and result = "*"
  )
}

/** Reassemble a template literal, keeping `${env:X}` markers intact. */
private string templateResource(Expr e) {
  exists(TemplateLiteral t | t = localSourceExpr(e) |
    result =
      strictconcat(int i, string part |
        part = templatePart(t.getElement(i))
      |
        part order by i
      )
  )
}

/**
 * Resolve `e` to the ALPS resource token it denotes: a string literal value,
 * an `${env:NAME}` marker, or a mix of the two recovered from a template.
 */
string resolveResource(Expr e) {
  result = flatResource(e)
  or
  result = objectPropertyResource(e)
  or
  result = templateResource(e)
}

/** How a resource token was recovered, for the unresolved-rate metric. */
string resourceOrigin(Expr e) {
  exists(Expr src | src = localSourceExpr(e) and src instanceof StringLiteral) and
  result = "literal"
  or
  exists(Expr src | src = localSourceExpr(e) and envRead(src, _)) and result = "env"
  or
  exists(TemplateLiteral t | t = localSourceExpr(e)) and result = "template"
  or
  exists(objectPropertyResource(e)) and result = "const"
}

// ---------------------------------------------------------------------------
// AWS -- named parameter model
// ---------------------------------------------------------------------------
private API::Node awsSdkRoot() { result = API::moduleImport("aws-sdk") }

/** `AWS`, `AWS.DynamoDB`, `AWS.DynamoDB.DocumentClient`, ... */
private API::Node awsSdkNamespace() {
  result = awsSdkRoot()
  or
  result = awsSdkRoot().getAMember()
  or
  result = awsSdkRoot().getAMember().getAMember()
}

/** An API node that denotes a client object for AWS catalog service `service`. */
API::Node awsServiceClient(string service) {
  exists(string ctor | awsClientCtor(ctor, service) |
    result = awsSdkNamespace().getMember(ctor).getInstance() or
    result = awsSdkNamespace().getMember(ctor).getReturn()
  )
  or
  exists(string mod | awsV3Module(mod, service) |
    result = API::moduleImport(mod).getAMember().getInstance() or
    result = API::moduleImport(mod).getAMember().getReturn()
  )
}

/** aws-sdk v2: `client.<method>(request)`. */
predicate awsV2Call(DataFlow::CallNode call, string service, string action, DataFlow::Node request) {
  exists(string m |
    call = awsServiceClient(service).getMember(m).getACall() and
    awsAction(m, service, action) and
    request = call.getArgument(0)
  )
}

/** aws-sdk v3: `client.send(new <Action>Command(request))`. */
predicate awsV3Call(DataFlow::NewNode cmd, string service, string action, DataFlow::Node request) {
  exists(string mod, string cls |
    awsV3Module(mod, service) and
    cmd = API::moduleImport(mod).getMember(cls).getAnInstantiation() and
    awsAction(cls, service, action) and
    request = cmd.getArgument(0)
  )
}

/** A resource identifier carried by a named property of an AWS request object. */
predicate awsResourceBinding(DataFlow::Node request, string service, string param, Expr value) {
  exists(ObjectExpr obj, Property p |
    obj = request.getALocalSource().asExpr() and
    awsResourceParam(service, param, _) and
    p = obj.getPropertyByName(param) and
    value = p.getInit()
  )
}

// ---------------------------------------------------------------------------
// GCP / Azure -- receiver chain model
// ---------------------------------------------------------------------------
private Expr chainStep(Expr e) {
  result = e.(MethodCallExpr).getReceiver()
  or
  result = e.(DotExpr).getBase()
  or
  exists(DataFlow::SourceNode s |
    s = DataFlow::valueNode(e).getALocalSource() and result = s.asExpr() and result != e
  )
}

/**
 * A call whose method name maps to a permission for some GCP or Azure service.
 *
 * Chain walking is seeded only from these, because the receiver-chain relation
 * is quadratic in the number of seeds and every other expression in the program
 * would contribute one.
 */
class VendorOperationCall extends MethodCallExpr {
  VendorOperationCall() {
    gcpMethod(this.getMethodName(), _, _) or azureMethod(this.getMethodName(), _, _)
  }
}

/** `e` and everything reachable by walking its receiver chain backwards. */
Expr chainAncestor(VendorOperationCall e) {
  result = e
  or
  result = chainStep(chainAncestor(e))
}

/** Holds if `f` imports an SDK module belonging to `service` of `vendor`. */
predicate vendorModuleImported(File f, string vendor, string service) {
  exists(Import i, string mod, string path |
    i.getFile() = f and
    path = i.getImportedPathString() and
    (path = mod or path.matches(mod + "/%"))
  |
    vendor = "gcp" and gcpModule(mod, service)
    or
    vendor = "azure" and azureModule(mod, service)
  )
}

/** The API-graph node for the SDK module of `service`, plus its members/instances. */
private API::Node vendorSdkModule(string vendor, string service) {
  exists(string mod |
    vendor = "gcp" and gcpModule(mod, service)
    or
    vendor = "azure" and azureModule(mod, service)
  |
    result = API::moduleImport(mod)
  )
}

/**
 * A value produced by `service`'s SDK: the module itself, one of its exported
 * classes, an instance of one, or anything a call on such an object returns.
 * Bounded to four hops so the closure stays proportional to the program.
 */
private API::Node vendorSdkValue(string vendor, string service) {
  result = vendorSdkModule(vendor, service)
  or
  result = vendorSdkValue0(vendor, service).getASuccessor()
}

private API::Node vendorSdkValue0(string vendor, string service) {
  result = vendorSdkModule(vendor, service)
  or
  result = vendorSdkModule(vendor, service).getASuccessor()
  or
  result = vendorSdkModule(vendor, service).getASuccessor().getASuccessor()
}

/**
 * Holds if the receiver chain of `call` bottoms out in a value that came from
 * `service`'s SDK.  This is what separates `cosmos.…items.create(x)` from
 * `container.create()` when one file imports several SDKs that share a method
 * name -- file-level import gating alone confuses the two.
 */
predicate chainRooted(MethodCallExpr call, string vendor, string service) {
  exists(DataFlow::SourceNode root |
    root = vendorSdkValue(vendor, service).asSource() and
    root.asExpr() = chainAncestor(call)
  )
}

/** A GCP or Azure SDK call whose method name maps to a permission. */
predicate chainCall(
  MethodCallExpr call, string vendor, string service, string permission, string confidence
) {
  exists(string m | m = call.getMethodName() |
    vendor = "gcp" and gcpMethod(m, service, permission)
    or
    vendor = "azure" and azureMethod(m, service, permission)
  ) and
  (
    chainRooted(call, vendor, service) and confidence = "high"
    or
    // Fall back to file-level import gating only when the chain root could not
    // be attributed to any SDK of this vendor at all.
    not chainRooted(call, vendor, _) and
    vendorModuleImported(call.getFile(), vendor, service) and
    confidence = "medium"
  )
}

/** A resource identifier supplied to a selector call in `call`'s receiver chain. */
predicate chainResourceBinding(
  MethodCallExpr call, string vendor, string service, string role, Expr value
) {
  // 1. selector call in the receiver chain: storage.bucket(B).file(K).download()
  exists(MethodCallExpr sel, string idx |
    sel = chainAncestor(call) and
    (
      vendor = "gcp" and gcpSelector(sel.getMethodName(), service, role, idx)
      or
      vendor = "azure" and azureSelector(sel.getMethodName(), service, role, idx)
    ) and
    value = sel.getArgument(idx.toInt())
  )
  or
  // 2. GAPIC-style request object: client.accessSecretVersion({ name: ... })
  exists(ObjectExpr obj, Property p, string param |
    obj = DataFlow::valueNode(call.getArgument(0)).getALocalSource().asExpr() and
    (
      vendor = "gcp" and gcpRequestParam(service, param, role)
      or
      vendor = "azure" and azureRequestParam(service, param, role)
    ) and
    p = obj.getPropertyByName(param) and
    value = p.getInit()
  )
  or
  // 3. positional resource argument: client.upload(container, blob, data)
  exists(string idx |
    (
      vendor = "gcp" and gcpArgPosition(call.getMethodName(), service, role, idx)
      or
      vendor = "azure" and azureArgPosition(call.getMethodName(), service, role, idx)
    ) and
    value = call.getArgument(idx.toInt())
  )
}

/** Enclosing function name, used for the per-function coverage metric. */
string enclosingFunctionName(Expr e) {
  exists(Function f | f = e.getEnclosingFunction() |
    result = f.getName()
    or
    not exists(f.getName()) and result = "<anonymous>"
  )
  or
  not exists(e.getEnclosingFunction()) and result = "<toplevel>"
}
