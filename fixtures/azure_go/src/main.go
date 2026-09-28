package main

import (
	"context"
	"os"

	"github.com/Azure/azure-sdk-for-go/sdk/data/azcosmos"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
)

func Handle(ctx context.Context, id string, body []byte) error {
	bc, err := azblob.NewClientFromConnectionString(os.Getenv("STORAGE_CONNECTION"), nil)
	if err != nil {
		return err
	}
	_, err = bc.UploadBuffer(ctx, os.Getenv("UPLOAD_CONTAINER"), "incoming/"+id+".json", body, nil)
	if err != nil {
		return err
	}
	_, err = bc.DownloadStream(ctx, "reference-data", "lookup.csv", nil)
	if err != nil {
		return err
	}

	cc, err := azcosmos.NewClientFromConnectionString(os.Getenv("COSMOS_CONNECTION"), nil)
	if err != nil {
		return err
	}
	db, err := cc.NewDatabase(os.Getenv("COSMOS_DB"))
	if err != nil {
		return err
	}
	container, err := db.NewContainer(os.Getenv("COSMOS_CONTAINER"))
	if err != nil {
		return err
	}
	_, err = container.CreateItem(ctx, azcosmos.NewPartitionKeyString(id), body, nil)
	if err != nil {
		return err
	}

	sc, err := azsecrets.NewClient(os.Getenv("VAULT_URL"), nil, nil)
	if err != nil {
		return err
	}
	_, err = sc.GetSecret(ctx, "payments-api-key", "", nil)
	return err
}

func main() {}
