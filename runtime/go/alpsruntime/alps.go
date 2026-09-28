// Package alpsruntime is the ALPS in-function runtime verifier (paper
// for Go.
//
// It loads the allowlist produced by the extraction phase and checks every SDK
// call against it before the call leaves the function.
//
// Post-deployment configuration changes: allowlist entries
// carry the *unresolved* ${env:NAME} template beside the resolved resource.
// The template is re-resolved against the live environment on every check, so
// changing a function's environment variable after deployment re-points the
// allowlist at the new resource without re-running static analysis, while a
// call to a resource that no variable names is still denied.
package alpsruntime

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Mode controls what happens when a call falls outside the allowlist.
type Mode string

const (
	ModeEnforce Mode = "enforce"
	ModeMonitor Mode = "monitor"
	ModeOff     Mode = "off"
)

var (
	envMarker   = regexp.MustCompile(`\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}`)
	sqsURL      = regexp.MustCompile(`^https?://sqs\.([\w-]+)\.amazonaws\.com/(\d+)/(.+)$`)
	placeholder = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)
)

// Entry is one allowlist entry produced by the extraction phase.
type Entry struct {
	Permission       string `json:"permission"`
	Resource         string `json:"resource"`
	ResourceTemplate string `json:"resource_template"`
	Service          string `json:"service"`
	Kind             string `json:"kind"`
	Function         string `json:"function"`
	Confidence       string `json:"confidence"`

	effective string
}

// Allowlist is the document the extraction phase writes.
type Allowlist struct {
	Version int     `json:"version"`
	Vendor  string  `json:"vendor"`
	Entries []Entry `json:"entries"`
}

// Decision records the outcome of one check.
type Decision struct {
	Allowed    bool              `json:"allowed"`
	Reason     string            `json:"reason"`
	Permission string            `json:"permission"`
	Resource   string            `json:"resource"`
	Candidates []string          `json:"candidates"`
	At         time.Time         `json:"at"`
	Context    map[string]string `json:"context,omitempty"`
}

// DeniedError is returned by Check in enforce mode.
type DeniedError struct{ Decision Decision }

func (e *DeniedError) Error() string {
	return fmt.Sprintf("ALPS denied %s on %s (%s)",
		e.Decision.Permission, e.Decision.Resource, e.Decision.Reason)
}

// Env abstracts the process environment so tests can vary it.
type Env interface {
	Get(name string) (string, bool)
}

// OSEnv reads the real process environment.
type OSEnv struct{}

func (OSEnv) Get(name string) (string, bool) { return os.LookupEnv(name) }

// MapEnv is an in-memory environment.
type MapEnv map[string]string

func (m MapEnv) Get(name string) (string, bool) { v, ok := m[name]; return v, ok }

// Verifier checks calls against the allowlist.
type Verifier struct {
	Mode        Mode
	Env         Env
	OnViolation func(Decision)

	// RefreshInterval bounds how often the environment is re-read; re-reading
	// on every call dominates the per-check cost.  Zero means always, which the
	// configuration-change tests use.
	RefreshInterval time.Duration

	mu          sync.Mutex
	lastRefresh time.Time
	vendor      string
	entries     []Entry
	index       map[string][]Entry
	envStamp    string
	checks      int
	violations  []Decision
}

// New builds a verifier from an in-memory allowlist.
func New(doc Allowlist, env Env, mode Mode) *Verifier {
	if env == nil {
		env = OSEnv{}
	}
	if mode == "" {
		mode = Mode(envOr(env, "ALPS_MODE", string(ModeEnforce)))
	}
	v := &Verifier{
		Mode: mode, Env: env, vendor: doc.Vendor, entries: doc.Entries,
		RefreshInterval: refreshIntervalFrom(env),
	}
	v.envStamp = v.stampEnv()
	v.index = v.buildIndex()
	return v
}

// Load reads an allowlist from disk.
func Load(path string, env Env, mode Mode) (*Verifier, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc Allowlist
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return New(doc, env, mode), nil
}

// LoadBytes builds a verifier from an allowlist already in memory, which is
// how the generated guard package reads its embedded copy.
func LoadBytes(raw []byte, env Env, mode Mode) (*Verifier, error) {
	var doc Allowlist
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return New(doc, env, mode), nil
}

func envOr(env Env, name, fallback string) string {
	if v, ok := env.Get(name); ok && v != "" {
		return v
	}
	return fallback
}

func refreshIntervalFrom(env Env) time.Duration {
	if raw, ok := env.Get("ALPS_REFRESH_MS"); ok {
		var ms int
		if _, err := fmt.Sscanf(raw, "%d", &ms); err == nil && ms >= 0 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return 100 * time.Millisecond
}

// ExpandTemplate substitutes ${env:NAME} markers; ok is false if any is unset.
func ExpandTemplate(template string, env Env) (string, bool) {
	complete := true
	out := envMarker.ReplaceAllStringFunc(template, func(m string) string {
		name := envMarker.FindStringSubmatch(m)[1]
		v, ok := env.Get(name)
		if !ok {
			complete = false
			return m
		}
		return v
	})
	return out, complete
}

// GlobMatch matches `*` against any run of characters, `/` included.
func GlobMatch(pattern, value string) bool {
	if pattern == "*" || pattern == value {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return false
	}
	parts := strings.Split(pattern, "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	rx, err := regexp.Compile("^" + strings.Join(parts, ".*") + "$")
	if err != nil {
		return false
	}
	return rx.MatchString(value)
}

func (v *Verifier) envNames() []string {
	seen := map[string]bool{}
	for _, e := range v.entries {
		for _, m := range envMarker.FindAllStringSubmatch(e.ResourceTemplate, -1) {
			seen[m[1]] = true
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func (v *Verifier) stampEnv() string {
	var b strings.Builder
	for _, n := range v.envNames() {
		val, _ := v.Env.Get(n)
		b.WriteString(n + "=" + val + " ")
	}
	return b.String()
}

func (v *Verifier) buildIndex() map[string][]Entry {
	index := map[string][]Entry{}
	for _, e := range v.entries {
		effective := e.Resource
		if e.ResourceTemplate != "" {
			if expanded, ok := ExpandTemplate(e.ResourceTemplate, v.Env); ok {
				effective = expanded
			}
		}
		// A template can expand to a fully-qualified identifier the deployment
		// supplied verbatim -- an SQS queue URL, say -- so apply the same
		// normalisation the extraction phase applied to the resolved value.
		if qualified, ok := NormaliseResource(effective, v.vendor); ok {
			effective = qualified
		}
		e.effective = effective
		index[e.Permission] = append(index[e.Permission], e)
	}
	return index
}

// RefreshIfConfigChanged re-expands the allowlist after a configuration change.
func (v *Verifier) RefreshIfConfigChanged() bool {
	if v.RefreshInterval > 0 {
		now := time.Now()
		if now.Sub(v.lastRefresh) < v.RefreshInterval {
			return false
		}
		v.lastRefresh = now
	}
	stamp := v.stampEnv()
	if stamp != v.envStamp {
		v.envStamp = stamp
		v.index = v.buildIndex()
		return true
	}
	return false
}

// Check decides whether `permission` on `resource` is within the allowlist.
// An empty resource means the call carries no resource identifier, which only
// an action-level (`*`) entry can satisfy.
func (v *Verifier) Check(permission, resource string, context map[string]string) (Decision, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	v.checks++
	if v.Mode == ModeOff {
		return Decision{Allowed: true, Reason: "disabled"}, nil
	}
	v.RefreshIfConfigChanged()

	candidates := v.index[permission]
	for _, c := range candidates {
		if resource == "" {
			if c.effective == "*" {
				return Decision{Allowed: true, Reason: "action-only",
					Permission: permission}, nil
			}
			continue
		}
		if GlobMatch(c.effective, resource) {
			return Decision{Allowed: true, Reason: "allowlisted",
				Permission: permission, Resource: resource}, nil
		}
	}

	reason := "permission-not-allowed"
	if len(candidates) > 0 {
		reason = "resource-not-allowed"
	}
	effective := make([]string, 0, len(candidates))
	for _, c := range candidates {
		effective = append(effective, c.effective)
	}
	d := Decision{
		Allowed:    false,
		Reason:     reason,
		Permission: permission,
		Resource:   resource,
		Candidates: effective,
		At:         time.Now(),
		Context:    context,
	}
	v.violations = append(v.violations, d)
	if v.OnViolation != nil {
		v.OnViolation(d)
	} else {
		blob, _ := json.Marshal(d)
		fmt.Fprintf(os.Stderr, "[ALPS] permission abuse blocked: %s\n", blob)
	}
	if v.Mode == ModeEnforce {
		return d, &DeniedError{Decision: d}
	}
	return d, nil
}

// Violations returns the denials recorded so far.
func (v *Verifier) Violations() []Decision {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]Decision, len(v.violations))
	copy(out, v.violations)
	return out
}

// Checks returns how many decisions were made.
func (v *Verifier) Checks() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.checks
}

// ---------------------------------------------------------------------------
// Runtime catalog
// ---------------------------------------------------------------------------

// ResourceMeta describes how to build a resource identifier for a service.
type ResourceMeta struct {
	Kind   string   `json:"kind"`
	Params []string `json:"params"`
	ARN    string   `json:"arn"`
}

// Catalog is the runtime half of the ALPS catalog.
type Catalog struct {
	AWS struct {
		IAMPrefix     map[string]string       `json:"iam_prefix"`
		Resources     map[string]ResourceMeta `json:"resources"`
		ClientAliases map[string]string       `json:"client_aliases"`
	} `json:"aws"`
	GCP struct {
		ResourceTemplate map[string]string `json:"resource_template"`
	} `json:"gcp"`
	Azure struct {
		ResourceTemplate map[string]string `json:"resource_template"`
	} `json:"azure"`

	Account string            `json:"-"`
	Region  string            `json:"-"`
	Context map[string]string `json:"-"`
}

// defaultDeployment is the account and region used when instrumentation did
// not record them, read the way the Python and JavaScript runtimes do.
func defaultDeployment() (account, region string) {
	account, region = os.Getenv("ALPS_ACCOUNT_ID"), os.Getenv("AWS_REGION")
	if account == "" {
		account = "*"
	}
	if region == "" {
		region = os.Getenv("ALPS_REGION")
	}
	if region == "" {
		region = "*"
	}
	return account, region
}

// LoadCatalog reads the compact runtime catalog.
func LoadCatalog(path string) (*Catalog, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Catalog
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	c.Account, c.Region = defaultDeployment()
	return &c, nil
}

// LoadCatalogBytes reads the compact runtime catalog from memory.
func LoadCatalogBytes(raw []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	c.Account, c.Region = defaultDeployment()
	return &c, nil
}

// ActionFor recovers the API action from an SDK operation name.
func (c *Catalog) ActionFor(operation string) string {
	bare := strings.TrimSuffix(operation, "Command")
	if bare == "" {
		return ""
	}
	return strings.ToUpper(bare[:1]) + bare[1:]
}

// IAMPrefixFor maps a catalog service key to its real IAM service prefix.
func (c *Catalog) IAMPrefixFor(service string) string {
	if p, ok := c.AWS.IAMPrefix[service]; ok {
		return p
	}
	return service
}

// NormaliseResource returns the identifier when a value already carries one.
func NormaliseResource(value, vendor string) (string, bool) {
	switch vendor {
	case "aws":
		if strings.HasPrefix(value, "arn:") {
			return value, true
		}
		if m := sqsURL.FindStringSubmatch(value); m != nil {
			return fmt.Sprintf("arn:aws:sqs:%s:%s:%s", m[1], m[2], m[3]), true
		}
	case "gcp":
		if strings.HasPrefix(value, "projects/") || strings.HasPrefix(value, "//") {
			return value, true
		}
	case "azure":
		if strings.HasPrefix(value, "/subscriptions/") {
			return value, true
		}
	}
	return "", false
}

// ResourceFor builds the AWS resource identifier a request targets.
func (c *Catalog) ResourceFor(service string, params map[string]string) string {
	meta, ok := c.AWS.Resources[service]
	if !ok || len(meta.Params) == 0 {
		return ""
	}
	bound := map[string]string{}
	for _, name := range meta.Params {
		if v, ok := params[name]; ok && v != "" {
			bound[name] = v
		}
	}
	if len(bound) == 0 {
		return ""
	}
	if len(bound) == 1 {
		for _, v := range bound {
			if q, ok := NormaliseResource(v, "aws"); ok {
				return q
			}
		}
	}
	known := map[string]string{"account": c.Account, "region": c.Region}
	for k, v := range c.Context {
		known[k] = v
	}
	for k, v := range bound {
		known[k] = v
	}
	return fill(meta.ARN, known)
}

// ResourceForVendor builds a GCP or Azure resource name from the call's roles.
func (c *Catalog) ResourceForVendor(vendor, service string, roles map[string]string) string {
	var templates map[string]string
	switch vendor {
	case "gcp":
		templates = c.GCP.ResourceTemplate
	case "azure":
		templates = c.Azure.ResourceTemplate
	default:
		return ""
	}
	template, ok := templates[service]
	if !ok {
		return ""
	}
	known := map[string]string{}
	for k, v := range c.Context {
		known[k] = v
	}
	for k, v := range roles {
		known[k] = v
	}
	return fill(template, known)
}

func fill(template string, known map[string]string) string {
	return placeholder.ReplaceAllStringFunc(template, func(m string) string {
		key := placeholder.FindStringSubmatch(m)[1]
		if v, ok := known[key]; ok {
			return v
		}
		return "*"
	})
}

// ResourceForInput builds the resource identifier for an aws-sdk-go-v2 request
// struct.  The SDK passes the operation input as an `any`, so the resource
// fields the catalog names are read reflectively -- the Go SDK has no
// parameter map equivalent to `req.params` in JavaScript or botocore.
func (c *Catalog) ResourceForInput(service string, input any) string {
	meta, ok := c.AWS.Resources[service]
	if !ok || len(meta.Params) == 0 || input == nil {
		return ""
	}
	v := reflect.ValueOf(input)
	for v.Kind() == reflect.Ptr || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return ""
	}
	params := map[string]string{}
	for _, name := range meta.Params {
		f := v.FieldByName(name)
		if !f.IsValid() {
			continue
		}
		for f.Kind() == reflect.Ptr {
			if f.IsNil() {
				break
			}
			f = f.Elem()
		}
		if f.Kind() == reflect.String {
			params[name] = f.String()
		}
	}
	return c.ResourceFor(service, params)
}
