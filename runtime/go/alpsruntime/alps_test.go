package alpsruntime

import (
	"errors"
	"path/filepath"
	"testing"
)

const orders = "arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Orders"

func testAllowlist() Allowlist {
	return Allowlist{
		Version: 1,
		Vendor:  "aws",
		Entries: []Entry{
			{
				Permission:       "dynamodb:PutItem",
				Resource:         orders,
				ResourceTemplate: "arn:aws:dynamodb:ap-northeast-2:123456789012:table/${env:ORDER_TABLE}",
				Service:          "dynamodb",
			},
			{
				Permission:       "s3:PutObject",
				Resource:         "arn:aws:s3:::alps-archive-prod/archive/*.json",
				ResourceTemplate: "arn:aws:s3:::${env:ARCHIVE_BUCKET}/archive/*.json",
				Service:          "s3",
			},
		},
	}
}

func baseEnv() MapEnv {
	return MapEnv{"ORDER_TABLE": "prod-Orders", "ARCHIVE_BUCKET": "alps-archive-prod"}
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		pattern, value string
		want           bool
	}{
		{"*", "anything", true},
		{"arn:aws:s3:::b/a/*.json", "arn:aws:s3:::b/a/1.json", true},
		{"arn:aws:s3:::b/a/*.json", "arn:aws:s3:::b/a/1.txt", false},
		{"arn:aws:s3:::b/x", "arn:aws:s3:::b/y", false},
	}
	for _, c := range cases {
		if got := GlobMatch(c.pattern, c.value); got != c.want {
			t.Errorf("GlobMatch(%q, %q) = %v, want %v", c.pattern, c.value, got, c.want)
		}
	}
}

func TestExpandTemplate(t *testing.T) {
	if got, ok := ExpandTemplate("t/${env:A}", MapEnv{"A": "v"}); !ok || got != "t/v" {
		t.Errorf("got %q %v, want t/v true", got, ok)
	}
	if _, ok := ExpandTemplate("t/${env:A}", MapEnv{}); ok {
		t.Error("a missing variable must report incomplete expansion")
	}
}

func TestAllowlistedCallPermitted(t *testing.T) {
	v := New(testAllowlist(), baseEnv(), ModeEnforce)
	d, err := v.Check("dynamodb:PutItem", orders, nil)
	if err != nil || !d.Allowed {
		t.Fatalf("expected allow, got %+v err=%v", d, err)
	}
}

func TestOtherResourceDenied(t *testing.T) {
	v := New(testAllowlist(), baseEnv(), ModeEnforce)
	v.OnViolation = func(Decision) {}
	_, err := v.Check("dynamodb:PutItem",
		"arn:aws:dynamodb:ap-northeast-2:123456789012:table/prod-Customers", nil)
	var denied *DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected DeniedError, got %v", err)
	}
	if denied.Decision.Reason != "resource-not-allowed" {
		t.Errorf("reason = %q", denied.Decision.Reason)
	}
}

func TestUnusedActionDenied(t *testing.T) {
	v := New(testAllowlist(), baseEnv(), ModeEnforce)
	v.OnViolation = func(Decision) {}
	_, err := v.Check("dynamodb:DeleteTable", orders, nil)
	var denied *DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected DeniedError, got %v", err)
	}
	if denied.Decision.Reason != "permission-not-allowed" {
		t.Errorf("reason = %q", denied.Decision.Reason)
	}
}

func TestMonitorModeDoesNotFail(t *testing.T) {
	var seen []Decision
	v := New(testAllowlist(), baseEnv(), ModeMonitor)
	v.OnViolation = func(d Decision) { seen = append(seen, d) }
	d, err := v.Check("s3:DeleteObject", "arn:aws:s3:::alps-archive-prod/archive/1.json", nil)
	if err != nil {
		t.Fatalf("monitor mode must not return an error, got %v", err)
	}
	if d.Allowed || len(seen) != 1 {
		t.Fatalf("expected one recorded violation, got %+v / %d", d, len(seen))
	}
}

// A post-deployment configuration change re-points the allowlist.
func TestConfigurationChangeRepointsAllowlist(t *testing.T) {
	env := baseEnv()
	v := New(testAllowlist(), env, ModeEnforce)
	v.RefreshInterval = 0
	v.OnViolation = func(Decision) {}

	if _, err := v.Check("dynamodb:PutItem", orders, nil); err != nil {
		t.Fatalf("baseline call must be allowed: %v", err)
	}

	env["ORDER_TABLE"] = "prod-Orders-v2"
	if _, err := v.Check("dynamodb:PutItem", orders+"-v2", nil); err != nil {
		t.Fatalf("the table named by the new configuration must be allowed: %v", err)
	}
	if _, err := v.Check("dynamodb:PutItem", orders, nil); err == nil {
		t.Fatal("the table no longer named by any variable must be denied")
	}
}

func TestUnsetVariableFallsBack(t *testing.T) {
	v := New(testAllowlist(), MapEnv{}, ModeEnforce)
	if _, err := v.Check("dynamodb:PutItem", orders, nil); err != nil {
		t.Fatalf("expected the build-time resource to remain valid: %v", err)
	}
}

func TestCatalog(t *testing.T) {
	c, err := LoadCatalog(filepath.Join("..", "..", "catalog.runtime.json"))
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	c.Account, c.Region = "123456789012", "ap-northeast-2"

	if got := c.ActionFor("putItem"); got != "PutItem" {
		t.Errorf("ActionFor(putItem) = %q", got)
	}
	if got := c.ActionFor("PutItemCommand"); got != "PutItem" {
		t.Errorf("ActionFor(PutItemCommand) = %q", got)
	}
	if got := c.IAMPrefixFor("stepfunctions"); got != "states" {
		t.Errorf("IAMPrefixFor(stepfunctions) = %q, want states", got)
	}
	if got := c.ResourceFor("dynamodb", map[string]string{"TableName": "prod-Orders"}); got != orders {
		t.Errorf("ResourceFor dynamodb = %q", got)
	}
	if got := c.ResourceFor("s3", map[string]string{"Bucket": "b", "Key": "archive/1.json"}); got != "arn:aws:s3:::b/archive/1.json" {
		t.Errorf("ResourceFor s3 = %q", got)
	}
	want := "arn:aws:sqs:ap-northeast-2:123456789012:archive-queue"
	got := c.ResourceFor("sqs", map[string]string{
		"QueueUrl": "https://sqs.ap-northeast-2.amazonaws.com/123456789012/archive-queue",
	})
	if got != want {
		t.Errorf("ResourceFor sqs = %q, want %q", got, want)
	}
	if got := c.ResourceForVendor("gcp", "storage", map[string]string{"bucket": "b", "object": "o.json"}); got != "projects/_/buckets/b/objects/o.json" {
		t.Errorf("ResourceForVendor gcp = %q", got)
	}
}

type scanInput struct {
	TableName *string
	Limit     *int32
}

type putObjectInput struct {
	Bucket *string
	Key    *string
}

func TestResourceForInput(t *testing.T) {
	c, err := LoadCatalog(filepath.Join("..", "..", "catalog.runtime.json"))
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	c.Account, c.Region = "123456789012", "ap-northeast-2"

	table := "prod-Orders"
	if got := c.ResourceForInput("dynamodb", &scanInput{TableName: &table}); got != orders {
		t.Errorf("ResourceForInput dynamodb = %q, want %q", got, orders)
	}

	bucket, key := "b", "archive/1.json"
	want := "arn:aws:s3:::b/archive/1.json"
	if got := c.ResourceForInput("s3", &putObjectInput{Bucket: &bucket, Key: &key}); got != want {
		t.Errorf("ResourceForInput s3 = %q, want %q", got, want)
	}
	if got := c.ResourceForInput("dynamodb", nil); got != "" {
		t.Errorf("nil input must yield no resource, got %q", got)
	}
}

func TestLoadBytes(t *testing.T) {
	raw := []byte(`{"version":1,"vendor":"aws","entries":[
		{"permission":"sqs:SendMessage","resource":"arn:aws:sqs:ap-northeast-2:123456789012:q",
		 "resource_template":"https://sqs.ap-northeast-2.amazonaws.com/123456789012/q"}]}`)
	v, err := LoadBytes(raw, MapEnv{}, ModeEnforce)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	// The template is a queue URL; it must normalise to the ARN form the
	// extraction phase emitted, or a legitimate call would be denied.
	if _, err := v.Check("sqs:SendMessage", "arn:aws:sqs:ap-northeast-2:123456789012:q", nil); err != nil {
		t.Errorf("queue URL template must normalise to its ARN: %v", err)
	}
}
