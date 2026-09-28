package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"alps/fixture/awsgo/alps/alpsguard"
	"alps/fixture/awsgo/alps/alpsruntime"
)

// End-to-end check that the generated guard package actually stops an abusive
// call inside the real aws-sdk-go-v2 middleware stack, before the request is
// signed or sent.
func newGuardedClient(t *testing.T) *dynamodb.Client {
	t.Helper()
	os.Setenv("ORDER_TABLE", "prod-Orders")
	os.Setenv("ARCHIVE_BUCKET", "alps-archive-prod")

	alpsguard.Verifier.Mode = alpsruntime.ModeEnforce
	alpsguard.Verifier.RefreshInterval = 0
	alpsguard.Verifier.OnViolation = func(alpsruntime.Decision) {}

	cfg := aws.Config{
		Region:      "ap-northeast-2",
		Credentials: aws.AnonymousCredentials{},
	}
	alpsguard.Options("dynamodb")(&cfg)
	return dynamodb.NewFromConfig(cfg)
}

func TestGuardBlocksAbusiveTable(t *testing.T) {
	client := newGuardedClient(t)
	_, err := client.Scan(context.Background(), &dynamodb.ScanInput{
		TableName: aws.String("prod-Customers"),
	})
	if err == nil {
		t.Fatal("expected the verifier to reject a scan of an unrelated table")
	}
	var denied *alpsruntime.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected an ALPS denial, got %T: %v", err, err)
	}
	if denied.Decision.Permission != "dynamodb:Scan" {
		t.Errorf("permission = %q", denied.Decision.Permission)
	}
	if denied.Decision.Reason != "resource-not-allowed" {
		t.Errorf("reason = %q", denied.Decision.Reason)
	}
}

func TestGuardBlocksUnusedAction(t *testing.T) {
	client := newGuardedClient(t)
	_, err := client.DeleteTable(context.Background(), &dynamodb.DeleteTableInput{
		TableName: aws.String("prod-Orders"),
	})
	var denied *alpsruntime.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("expected an ALPS denial, got %T: %v", err, err)
	}
	if denied.Decision.Reason != "permission-not-allowed" {
		t.Errorf("reason = %q", denied.Decision.Reason)
	}
}

func TestGuardAllowsLegitimateCall(t *testing.T) {
	client := newGuardedClient(t)
	// The verifier runs before the request is signed, so this proceeds past the
	// check and fails later on the network -- which is exactly what must happen.
	_, err := client.Scan(context.Background(), &dynamodb.ScanInput{
		TableName: aws.String("prod-Orders"),
	})
	var denied *alpsruntime.DeniedError
	if errors.As(err, &denied) {
		t.Fatalf("a legitimate call must not be denied: %v", denied)
	}
	if err != nil && !strings.Contains(err.Error(), "ALPS") {
		t.Logf("call reached the network and failed there, as expected: %v", err)
	}
}
