package main

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
)

var (
	ddb *dynamodb.Client
	s3c *s3.Client
	sn  *sns.Client
)

func initClients() {
	cfg, _ := config.LoadDefaultConfig(context.TODO())
	ddb = dynamodb.NewFromConfig(cfg)
	s3c = s3.NewFromConfig(cfg)
	sn = sns.NewFromConfig(cfg)
}
