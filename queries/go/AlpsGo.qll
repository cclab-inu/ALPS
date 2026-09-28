/**
 * ALPS least-privilege extraction library for Go.
 *
 * Serverless Go functions are analysed from source without their module cache
 * being populated, so this library deliberately works at the AST level --
 * selector name plus the import set of the enclosing file -- rather than
 * relying on resolved package types, which are unavailable for an
 * un-vendored build.
 *
 *   AWS    `client.Scan(ctx, &dynamodb.ScanInput{TableName: ...})`
 *          -> named field of the request struct literal.
 *   GCP    `sc.Bucket(B).Object(K).NewReader(ctx)`
 *   Azure  `bc.UploadBuffer(ctx, container, blob, ...)`
 *          -> receiver-chain selector, or a positional argument.
 */

import go
import AlpsCatalog

// ---------------------------------------------------------------------------
// Imports
// ---------------------------------------------------------------------------
/** Holds if `f` imports a package whose path is `path`. */
predicate fileImports(File f, string path) {
  exists(ImportSpec i | i.getFile() = f and path = i.getPath())
}

/** Holds if `f` imports the AWS SDK package for catalog service `service`. */
predicate awsPackageImported(File f, string service) {
  exists(string path |
    fileImports(f, path) and
    (
      path = "github.com/aws/aws-sdk-go-v2/service/" + service or
      path = "github.com/aws/aws-sdk-go/service/" + service
    )
  )
}

/** Holds if `f` imports the SDK module of `service` for `vendor`. */
predicate vendorPackageImported(File f, string vendor, string service) {
  exists(string mod, string path | fileImports(f, path) |
    (
      vendor = "gcp" and gcpModule(mod, service)
      or
      vendor = "azure" and azureModule(mod, service)
    ) and
    (path = mod or path.matches(mod + "/%"))
  )
}

// ---------------------------------------------------------------------------
// Resource value resolution
// ---------------------------------------------------------------------------
/** Holds if `e` is `os.Getenv("NAME")`. */
predicate envRead(Expr e, string name) {
  exists(CallExpr c, SelectorExpr s |
    c = e and
    s = c.getCalleeExpr().stripParens() and
    s.getSelector().getName() = "Getenv" and
    s.getBase().(Ident).getName() = "os" and
    name = c.getArgument(0).(StringLit).getValue()
  )
}

/** Unwrap `aws.String(x)`, `&x`, `*x` and parentheses. */
Expr unwrap(Expr e) {
  result = e.stripParens()
  or
  exists(CallExpr c, SelectorExpr s |
    c = e.stripParens() and
    s = c.getCalleeExpr().stripParens() and
    s.getSelector().getName() = ["String", "ToString"] and
    result = unwrap(c.getArgument(0))
  )
  or
  result = unwrap(e.stripParens().(UnaryExpr).getOperand())
  or
  result = unwrap(e.stripParens().(StarExpr).getBase())
}

/**
 * The single initialiser of a package-level or local variable, so that
 * `bucket := os.Getenv("B")` followed by a use of `bucket` still resolves.
 */
private Expr variableInit(Expr e) {
  exists(Variable v |
    e.(Ident).uses(v) and
    result = v.getAWrite().getRhs().asExpr() and
    strictcount(Write w | w = v.getAWrite()) = 1
  )
  or
  // Multi-return assignment: `container, err := db.NewContainer(id)` binds the
  // whole call as the single right-hand side, which the SSA write above does
  // not expose as an expression.
  exists(Variable v, Assignment a |
    e.(Ident).uses(v) and
    a.getAnLhs().(Ident).refersTo(v) and
    a.getNumRhs() = 1 and
    a.getNumLhs() > 1 and
    result = a.getRhs(0)
  )
}

/** A resource token that does not recurse through string concatenation. */
private string flatResource(Expr e) {
  exists(Expr u | u = unwrap(e) or u = unwrap(variableInit(unwrap(e))) |
    result = u.(StringLit).getValue()
    or
    exists(string n | envRead(u, n) and result = "${env:" + n + "}")
  )
}

private string concatPart(Expr e) {
  result = flatResource(e)
  or
  not exists(flatResource(e)) and
  not e.stripParens() instanceof AddExpr and
  result = "*"
}

/** `"incoming/" + id + ".json"` -> `incoming/*.json`. */
private string concatResource(Expr e) {
  exists(AddExpr a | a = unwrap(e) |
    result = concatOperand(a.getLeftOperand()) + concatOperand(a.getRightOperand())
  )
}

private string concatOperand(Expr e) {
  exists(AddExpr a | a = unwrap(e) |
    result = concatOperand(a.getLeftOperand()) + concatOperand(a.getRightOperand())
  )
  or
  not unwrap(e) instanceof AddExpr and result = concatPart(e)
}

/** Resolve `e` to the ALPS resource token it denotes. */
string resolveResource(Expr e) {
  result = flatResource(e)
  or
  result = concatResource(e)
}

/** How a resource token was recovered. */
string resourceOrigin(Expr e) {
  (unwrap(e) instanceof StringLit or unwrap(variableInit(unwrap(e))) instanceof StringLit) and
  result = "literal"
  or
  (envRead(unwrap(e), _) or envRead(unwrap(variableInit(unwrap(e))), _)) and result = "env"
  or
  unwrap(e) instanceof AddExpr and result = "template"
}

// ---------------------------------------------------------------------------
// Call shape
// ---------------------------------------------------------------------------
/** A method-style call `recv.Name(args)`. */
predicate methodCall(CallExpr call, Expr receiver, string name) {
  exists(SelectorExpr s |
    s = call.getCalleeExpr().stripParens() and
    receiver = s.getBase() and
    name = s.getSelector().getName()
  )
}

private Expr chainStep(Expr e) {
  exists(Expr recv | methodCall(e, recv, _) and result = recv)
  or
  result = e.stripParens().(SelectorExpr).getBase()
  or
  result = variableInit(e.stripParens())
}

/** `e` and everything reachable by walking its receiver chain backwards. */
Expr chainAncestor(Expr e) {
  result = e
  or
  result = chainStep(chainAncestor(e))
}

// ---------------------------------------------------------------------------
// AWS -- named field of the request struct literal
// ---------------------------------------------------------------------------
/** `client.Scan(ctx, &dynamodb.ScanInput{...})`. */
predicate awsCall(CallExpr call, string service, string action) {
  exists(string m |
    methodCall(call, _, m) and
    awsAction(m, service, action) and
    awsPackageImported(call.getFile(), service)
  )
}

/** A resource identifier carried by a named field of an AWS request struct. */
predicate awsResourceBinding(CallExpr call, string service, string param, Expr value) {
  exists(CompositeLit lit, int i |
    lit = unwrap(call.getAnArgument()) and
    awsResourceParam(service, param, _) and
    lit.getKey(i).(Ident).getName() = param and
    value = lit.getValue(i)
  )
}

// ---------------------------------------------------------------------------
// GCP / Azure
// ---------------------------------------------------------------------------
predicate chainCall(CallExpr call, string vendor, string service, string permission) {
  exists(string m | methodCall(call, _, m) |
    vendor = "gcp" and gcpMethod(m, service, permission)
    or
    vendor = "azure" and azureMethod(m, service, permission)
  ) and
  vendorPackageImported(call.getFile(), vendor, service)
}

predicate chainResourceBinding(
  CallExpr call, string vendor, string service, string role, Expr value
) {
  // selector in the receiver chain: sc.Bucket(B).Object(K).NewReader(ctx)
  exists(CallExpr sel, string m, string idx |
    sel = chainAncestor(call) and
    methodCall(sel, _, m) and
    (
      vendor = "gcp" and gcpSelector(m, service, role, idx)
      or
      vendor = "azure" and azureSelector(m, service, role, idx)
    ) and
    value = sel.getArgument(idx.toInt())
  )
  or
  // positional resource argument: bc.UploadBuffer(ctx, container, blob, data, nil)
  exists(string m, string idx |
    methodCall(call, _, m) and
    (
      vendor = "gcp" and gcpArgPosition(m, service, role, idx)
      or
      vendor = "azure" and azureArgPosition(m, service, role, idx)
    ) and
    value = call.getArgument(idx.toInt())
  )
}

/** Enclosing function name, used for the per-function coverage metric. */
string enclosingFunctionName(Expr e) {
  exists(FuncDecl f | f = e.getEnclosingFunction().(FuncDecl) and result = f.getName())
  or
  not e.getEnclosingFunction() instanceof FuncDecl and result = "<toplevel>"
}
