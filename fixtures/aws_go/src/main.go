package main

import (
	"context"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
)

var (
	ddb *dynamodb.Client
	s3c *s3.Client
	sn  *sns.Client
	sq  *sqs.Client
)

func init() {
	cfg, _ := config.LoadDefaultConfig(context.TODO())
	ddb = dynamodb.NewFromConfig(cfg)
	s3c = s3.NewFromConfig(cfg)
	sn = sns.NewFromConfig(cfg)
	sq = sqs.NewFromConfig(cfg)
}

func CreateOrder(ctx context.Context) error {
	_, err := ddb.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(os.Getenv("ORDER_TABLE")),
	})
	if err != nil {
		return err
	}
	_, err = sn.Publish(ctx, &sns.PublishInput{
		TopicArn: aws.String(os.Getenv("ORDER_TOPIC_ARN")),
	})
	return err
}

func ListOrders(ctx context.Context) error {
	_, err := ddb.Scan(ctx, &dynamodb.ScanInput{
		TableName: aws.String(os.Getenv("ORDER_TABLE")),
	})
	return err
}

func Archive(ctx context.Context) error {
	_, err := s3c.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(os.Getenv("ARCHIVE_BUCKET")),
		Key:    aws.String("archive/latest.json"),
	})
	if err != nil {
		return err
	}
	_, err = s3c.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("static-assets-prod"),
		Key:    aws.String("manifest.json"),
	})
	if err != nil {
		return err
	}
	_, err = sq.SendMessage(ctx, &sqs.SendMessageInput{
		QueueUrl: aws.String(os.Getenv("ARCHIVE_QUEUE_URL")),
	})
	return err
}

func main() {}
