/**
 * ALPS least-privilege extraction library for Python.
 *
 * Mirrors the JavaScript library: AWS uses the named-parameter model (boto3
 * passes resource identifiers as keyword arguments, or on a `resource()`
 * selector such as `dynamodb.Table(T)`), while GCP and Azure use the
 * receiver-chain model.
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.ApiGraphs
import AlpsCatalog

// ---------------------------------------------------------------------------
// Resource value resolution
// ---------------------------------------------------------------------------
/** Holds if `e` reads the environment variable `name`. */
predicate envRead(Expr e, string name) {
  // os.environ["NAME"] / os.environ.get("NAME")
  exists(Subscript s |
    s = e and
    isOsEnviron(s.getObject()) and
    name = s.getIndex().(StringLiteral).getText()
  )
  or
  exists(Call c, Attribute a |
    c = e and
    a = c.getFunc() and
    a.getName() = "get" and
    isOsEnviron(a.getObject()) and
    name = c.getArg(0).(StringLiteral).getText()
  )
  or
  // os.getenv("NAME")
  exists(Call c, Attribute a |
    c = e and
    a = c.getFunc() and
    a.getName() = "getenv" and
    a.getObject().(Name).getId() = "os" and
    name = c.getArg(0).(StringLiteral).getText()
  )
}

private predicate isOsEnviron(Expr e) {
  exists(Attribute a | a = e and a.getName() = "environ" and a.getObject().(Name).getId() = "os")
  or
  e.(Name).getId() = "environ"
}

/**
 * Holds if `use` reads a module-level variable whose only assignment is `def`.
 *
 * Serverless Python puts both the SDK client and the resource-name constants at
 * module scope and reads them inside the handler, which local data flow does not
 * connect -- so the assignment is followed explicitly here.
 */
predicate moduleGlobalDef(DataFlow::Node use, DataFlow::Node def) {
  exists(Variable v, AssignStmt a, Name read |
    read = use.asExpr() and
    read.getVariable() = v and
    a.getATarget().(Name).getVariable() = v and
    def.asExpr() = a.getValue() and
    v.getScope() instanceof Module and
    strictcount(AssignStmt other | other.getATarget().(Name).getVariable() = v) = 1
  )
}

/**
 * Holds if module `dst` does `from <src> import <name>`.
 *
 * The imported module is matched on its dotted name, allowing a package
 * prefix, because a function package is indexed from whichever directory
 * CodeQL was pointed at.
 */
private predicate importsName(Module dst, Module src, string name) {
  exists(ImportMember im, ImportExpr ie, string modname |
    im.getEnclosingModule() = dst and
    im.getName() = name and
    ie = im.getModule() and
    modname = ie.getImportedModuleName() and
    (src.getName() = modname or src.getName().matches("%." + modname))
  )
}

/**
 * Holds if `use` reads a name imported from another module of the same
 * function package, whose single module-level assignment is `def`.
 *
 * `clients.py` holding the SDK clients and `handler.py` doing
 * `from clients import dynamo` is the standard way to share a warm client
 * across handlers, and neither local data flow nor the API graph crosses that
 * boundary on its own.
 */
predicate importedGlobalDef(DataFlow::Node use, DataFlow::Node def) {
  exists(Name read, string name, Variable v, AssignStmt a, Module src |
    read = use.asExpr() and
    name = read.getId() and
    importsName(read.getEnclosingModule(), src, name) and
    a.getScope() = src and
    a.getATarget().(Name).getVariable() = v and
    v.getId() = name and
    def.asExpr() = a.getValue() and
    strictcount(AssignStmt other |
      other.getScope() = src and other.getATarget().(Name).getVariable() = v
    ) = 1
  )
}

/**
 * Like `moduleGlobalDef`, but without the single-assignment restriction.
 *
 * That restriction is right for a resource *constant* -- a reassigned name is
 * ambiguous and must not be resolved to one value -- but wrong for an SDK
 * *client*, which real code routinely rebinds (a module-level
 * `boto3.client("dynamodb")` overridden inside a function for local testing).
 * Every binding is a client for the same service, so any of them may be used.
 */
predicate moduleGlobalBinding(DataFlow::Node use, DataFlow::Node def) {
  exists(Variable v, AssignStmt a, Name read |
    read = use.asExpr() and
    read.getVariable() = v and
    a.getATarget().(Name).getVariable() = v and
    def.asExpr() = a.getValue() and
    v.getScope() instanceof Module
  )
}

/** `n` itself, plus any node it has a local data-flow source in. */
private DataFlow::Node localSource(DataFlow::Node n) {
  result = n
  or
  result = n.getALocalSource()
  or
  exists(DataFlow::Node def | moduleGlobalDef(n, def) | result = def or result = def.getALocalSource())
  or
  exists(DataFlow::Node def | importedGlobalDef(n, def) | result = def or result = def.getALocalSource())
}

/** A resource token that does not recurse through f-strings / format calls. */
private string flatResource(DataFlow::Node n) {
  exists(DataFlow::Node src, Expr e | src = localSource(n) and e = src.asExpr() |
    result = e.(StringLiteral).getText()
    or
    exists(string name | envRead(e, name) and result = "${env:" + name + "}")
  )
}

private string formatPart(Expr e) {
  result = e.(StringLiteral).getText()
  or
  not e instanceof StringLiteral and
  (
    result = flatResource(DataFlow::exprNode(e))
    or
    not exists(flatResource(DataFlow::exprNode(e))) and result = "*"
  )
}

/** f-strings: `f"incoming/{key}.json"` -> `incoming/*.json`. */
private string fstringResource(DataFlow::Node n) {
  exists(Fstring f | f = localSource(n).asExpr() |
    result =
      strictconcat(int i, string part |
        part = formatPart(f.getValue(i))
      |
        part order by i
      )
  )
}

/**
 * `"{}-orders".format(STAGE)` -> `${env:STAGE}-orders`.
 *
 * A `str.format` template is reassembled from its arguments so that an
 * environment-derived component survives into the allowlist instead of
 * collapsing to a wildcard.
 */
private string formatCallResource(DataFlow::Node n) {
  exists(Call c, Attribute a, StringLiteral tmpl |
    c = localSource(n).asExpr() and
    a = c.getFunc() and
    a.getName() = "format" and
    tmpl = a.getObject() and
    result =
      strictconcat(int i, string part |
        part = formatSegment(c, tmpl.getText(), i)
      |
        part order by i
      )
  )
}

/**
 * Segment `i` of a `str.format` template: the literal runs are the text
 * between the braces, and each `{}` is the resolution of the matching
 * positional argument.
 */
bindingset[template]
private string formatSegment(Call call, string template, int i) {
  // Even positions are the literal runs between the braces...
  exists(int lit | result = template.splitAt("{}", lit) and i = 2 * lit)
  or
  // ...and odd positions are the substituted positional arguments.
  exists(int argIndex |
    argIndex in [0 .. 9] and
    exists(template.splitAt("{}", argIndex + 1)) and
    i = 2 * argIndex + 1
  |
    result = flatResource(DataFlow::exprNode(call.getArg(argIndex)))
    or
    not exists(flatResource(DataFlow::exprNode(call.getArg(argIndex)))) and result = "*"
  )
}

/** Resolve `n` to the ALPS resource token it denotes. */
string resolveResource(DataFlow::Node n) {
  result = flatResource(n)
  or
  result = fstringResource(n)
  or
  result = formatCallResource(n)
}

/** How a resource token was recovered. */
string resourceOrigin(DataFlow::Node n) {
  localSource(n).asExpr() instanceof StringLiteral and result = "literal"
  or
  envRead(localSource(n).asExpr(), _) and result = "env"
  or
  localSource(n).asExpr() instanceof Fstring and result = "template"
  or
  exists(formatCallResource(n)) and result = "template"
}

// ---------------------------------------------------------------------------
// AWS -- boto3
// ---------------------------------------------------------------------------
/** `boto3.client("s3")` / `boto3.resource("dynamodb")` / `session.client("sns")`. */
predicate boto3ClientCall(DataFlow::CallCfgNode call, string service) {
  (
    call = API::moduleImport("boto3").getMember(["client", "resource"]).getACall()
    or
    call =
      API::moduleImport("boto3")
          .getMember("session")
          .getMember("Session")
          .getReturn()
          .getMember(["client", "resource"])
          .getACall()
    or
    call = API::moduleImport("boto3").getMember("Session").getReturn().getMember(["client", "resource"]).getACall()
  ) and
  (
    service = call.getArg(0).asExpr().(StringLiteral).getText()
    or
    service = call.getArgByName("service_name").asExpr().(StringLiteral).getText()
  )
}

/** A node holding a boto3 client or resource for `service`. */
DataFlow::Node boto3ClientValue(string service) {
  exists(DataFlow::CallCfgNode c | boto3ClientCall(c, service) |
    result = c
    or
    c.(DataFlow::LocalSourceNode).flowsTo(result)
    or
    exists(DataFlow::Node def | moduleGlobalBinding(result, def) and def = c)
    or
    exists(DataFlow::Node def | importedGlobalDef(result, def) and def = c)
  )
  or
  // The client is handed to a helper: `write_through(s3, ...)` then
  // `client.put_object(...)` inside it.  One interprocedural hop is enough for
  // the wrapper functions serverless code actually uses.
  exists(DataFlow::CallCfgNode call, Function f, int i, DataFlow::ParameterNode pn |
    call.getArg(i) = boto3ClientDirect(service) and
    calleeByName(call, f) and
    pn.getParameter() = f.getArg(i) and
    (result = pn or pn.(DataFlow::LocalSourceNode).flowsTo(result))
  )
}

/** A boto3 client without the interprocedural hop, to keep the recursion finite. */
private DataFlow::Node boto3ClientDirect(string service) {
  exists(DataFlow::CallCfgNode c | boto3ClientCall(c, service) |
    result = c
    or
    c.(DataFlow::LocalSourceNode).flowsTo(result)
    or
    exists(DataFlow::Node def | moduleGlobalBinding(result, def) and def = c)
    or
    exists(DataFlow::Node def | importedGlobalDef(result, def) and def = c)
  )
}

/** Resolve a direct call `f(...)` to the function `f` it names. */
private predicate calleeByName(DataFlow::CallCfgNode call, Function f) {
  call.getFunction().asExpr().(Name).getId() = f.getName()
}

/** An AWS SDK operation call: `client.scan(TableName=...)`. */
predicate awsCall(DataFlow::MethodCallNode call, string service, string action) {
  exists(string m |
    call.calls(boto3ClientValue(service), m) and
    awsAction(m, service, action)
  )
  or
  // Operation invoked on a resource-API object: dynamodb.Table(T).put_item(...)
  exists(string m, DataFlow::MethodCallNode sel |
    m = call.getMethodName() and
    awsAction(m, service, action) and
    sel = pyChainAncestor(call) and
    awsSelector(sel.getMethodName(), service, _, _) and
    sel.getObject() = boto3ClientValue(service)
  )
}

/** Resource identifiers reachable from an AWS operation call. */
predicate awsResourceBinding(
  DataFlow::MethodCallNode call, string service, string param, DataFlow::Node value
) {
  // keyword argument on the operation itself
  awsResourceParam(service, param, _) and
  value = call.getArgByName(param)
  or
  // argument of a boto3 resource selector in the receiver chain
  exists(DataFlow::MethodCallNode sel, string idx |
    sel = pyChainAncestor(call) and
    awsSelector(sel.getMethodName(), service, param, idx) and
    value = sel.getArg(idx.toInt())
  )
}

// ---------------------------------------------------------------------------
// Receiver chain (shared by boto3 resource API, GCP and Azure)
// ---------------------------------------------------------------------------
private DataFlow::Node chainStep(DataFlow::Node n) {
  result = n.(DataFlow::MethodCallNode).getObject()
  or
  result = n.getALocalSource() and result != n
  or
  moduleGlobalDef(n, result)
  or
  importedGlobalDef(n, result)
}

/** `n` and everything reachable by walking its receiver chain backwards. */
DataFlow::Node pyChainAncestor(DataFlow::Node n) {
  result = n
  or
  result = chainStep(pyChainAncestor(n))
}

// ---------------------------------------------------------------------------
// GCP / Azure
// ---------------------------------------------------------------------------
/** Holds if `f` imports an SDK module belonging to `service` of `vendor`. */
predicate vendorModuleImported(File f, string vendor, string service) {
  exists(string mod, string path |
    importedModulePath(f, path) and
    (path = mod or path.matches(mod + ".%"))
  |
    vendor = "gcp" and gcpModule(mod, service)
    or
    vendor = "azure" and azureModule(mod, service)
  )
}

/**
 * A fully-qualified module path imported by `f`.  `from google.cloud import
 * storage` must resolve to `google.cloud.storage`, not to `google.cloud` --
 * otherwise a single import makes every Google service look present.
 */
private predicate importedModulePath(File f, string path) {
  exists(ImportExpr i | i.getLocation().getFile() = f and path = i.getImportedModuleName())
  or
  exists(ImportMember m, ImportExpr i |
    m.getLocation().getFile() = f and
    i = m.getModule() and
    path = i.getImportedModuleName() + "." + m.getName()
  )
}

private API::Node vendorSdkModule(string vendor, string service) {
  exists(string mod |
    vendor = "gcp" and gcpModule(mod, service)
    or
    vendor = "azure" and azureModule(mod, service)
  |
    result = API::moduleImport(mod)
    or
    // `from google.cloud import storage` is a member of the parent package.
    exists(string parent, string child |
      (
        vendor = "gcp" and gcpModuleSplit(mod, parent, child)
        or
        vendor = "azure" and azureModuleSplit(mod, parent, child)
      ) and
      result = API::moduleImport(parent).getMember(child)
    )
  )
}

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

/** Holds if the receiver chain of `call` bottoms out in `service`'s SDK. */
predicate chainRooted(DataFlow::MethodCallNode call, string vendor, string service) {
  vendorSdkValue(vendor, service).asSource() = pyChainAncestor(call)
}

/** A GCP or Azure SDK call whose method name maps to a permission. */
predicate chainCall(
  DataFlow::MethodCallNode call, string vendor, string service, string permission,
  string confidence
) {
  exists(string m | m = call.getMethodName() |
    vendor = "gcp" and gcpMethod(m, service, permission)
    or
    vendor = "azure" and azureMethod(m, service, permission)
  ) and
  (
    chainRooted(call, vendor, service) and confidence = "high"
    or
    not chainRooted(call, vendor, _) and
    vendorModuleImported(call.getLocation().getFile(), vendor, service) and
    confidence = "medium"
  )
}

/** A resource identifier reachable from a GCP / Azure SDK call. */
predicate chainResourceBinding(
  DataFlow::MethodCallNode call, string vendor, string service, string role, DataFlow::Node value
) {
  exists(DataFlow::MethodCallNode sel, string idx |
    sel = pyChainAncestor(call) and
    (
      vendor = "gcp" and gcpSelector(sel.getMethodName(), service, role, idx)
      or
      vendor = "azure" and azureSelector(sel.getMethodName(), service, role, idx)
    ) and
    value = sel.getArg(idx.toInt())
  )
  or
  exists(string param |
    (
      vendor = "gcp" and gcpRequestParam(service, param, role)
      or
      vendor = "azure" and azureRequestParam(service, param, role)
    ) and
    value = call.getArgByName(param)
  )
  or
  exists(string idx |
    (
      vendor = "gcp" and gcpArgPosition(call.getMethodName(), service, role, idx)
      or
      vendor = "azure" and azureArgPosition(call.getMethodName(), service, role, idx)
    ) and
    value = call.getArg(idx.toInt())
  )
  or
  // The resource argument is itself built by a path helper:
  //   topic = publisher.topic_path(project, name); publisher.publish(topic, data)
  exists(string idx, string selIdx, DataFlow::MethodCallNode sel |
    (
      vendor = "gcp" and gcpArgPosition(call.getMethodName(), service, role, idx)
      or
      vendor = "azure" and azureArgPosition(call.getMethodName(), service, role, idx)
    ) and
    sel = pyChainAncestor(call.getArg(idx.toInt())) and
    (
      vendor = "gcp" and gcpSelector(sel.getMethodName(), service, role, selIdx)
      or
      vendor = "azure" and azureSelector(sel.getMethodName(), service, role, selIdx)
    ) and
    value = sel.getArg(selIdx.toInt())
  )
}

/** Enclosing function name, used for the per-function coverage metric. */
string enclosingFunctionName(DataFlow::Node n) {
  exists(Function f | f = n.asExpr().getScope() and result = f.getName())
  or
  not n.asExpr().getScope() instanceof Function and result = "<toplevel>"
}
