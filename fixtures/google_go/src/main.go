package main

import (
	"context"
	"os"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/pubsub"
	"cloud.google.com/go/storage"
)

func Ingest(ctx context.Context, id string) error {
	sc, err := storage.NewClient(ctx)
	if err != nil {
		return err
	}
	w := sc.Bucket(os.Getenv("RAW_BUCKET")).Object("incoming/" + id + ".json").NewWriter(ctx)
	if err := w.Close(); err != nil {
		return err
	}

	r, err := sc.Bucket("alps-reference-data").Object("lookup.csv").NewReader(ctx)
	if err != nil {
		return err
	}
	defer r.Close()

	pc, err := pubsub.NewClient(ctx, "alps-demo")
	if err != nil {
		return err
	}
	pc.Topic(os.Getenv("INGEST_TOPIC")).Publish(ctx, &pubsub.Message{Data: []byte("ingested")})

	fc, err := firestore.NewClient(ctx, "alps-demo")
	if err != nil {
		return err
	}
	_, err = fc.Collection(os.Getenv("ORDER_COLLECTION")).Doc(id).Set(ctx, map[string]string{})
	return err
}

func main() {}
