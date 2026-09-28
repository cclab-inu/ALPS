package main

import (
	"context"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
)

type Event struct {
	TableName string
	Key       string
	ReadOnly  bool
}

// H1  cross-file client + env-composed table name
func ReadOrders(ctx context.Context) error {
	_, err := ddb.Scan(ctx, &dynamodb.ScanInput{
		TableName: aws.String(os.Getenv("STAGE") + "-orders"),
	})
	return err
}

// H2  resource name supplied by the caller's event payload -- undecidable
func ReadDynamic(ctx context.Context, e Event) error {
	_, err := ddb.GetItem(ctx, &dynamodb.GetItemInput{TableName: aws.String(e.TableName)})
	return err
}

// H3  the client is a function parameter
func writeThrough(ctx context.Context, client *s3.Client, bucket, key string) error {
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	return err
}

func Upload(ctx context.Context) error {
	return writeThrough(ctx, s3c, os.Getenv("UPLOAD_BUCKET"), "u/1.json")
}

// H5  straightforward call, must still be found alongside the hard ones
func Notify(ctx context.Context) error {
	_, err := sn.Publish(ctx, &sns.PublishInput{TopicArn: aws.String(os.Getenv("ALERT_TOPIC"))})
	return err
}

func main() { initClients() }
