'use strict';
const { BlobServiceClient } = require('@azure/storage-blob');
const { QueueServiceClient } = require('@azure/storage-queue');
const { CosmosClient } = require('@azure/cosmos');
const { SecretClient } = require('@azure/keyvault-secrets');
const { ServiceBusClient } = require('@azure/service-bus');

const blobService = BlobServiceClient.fromConnectionString(process.env.STORAGE_CONNECTION);
const queueService = QueueServiceClient.fromConnectionString(process.env.STORAGE_CONNECTION);
const cosmos = new CosmosClient(process.env.COSMOS_CONNECTION);
const secretClient = new SecretClient(process.env.VAULT_URL, null);
const sbClient = new ServiceBusClient(process.env.SERVICEBUS_CONNECTION);

module.exports = async function (context, req) {
  const container = blobService.getContainerClient(process.env.UPLOAD_CONTAINER);
  await container.getBlockBlobClient(`incoming/${req.body.id}.json`).upload('{}', 2);

  await blobService
    .getContainerClient('reference-data')
    .getBlobClient('lookup.csv')
    .download();

  await queueService.getQueueClient(process.env.WORK_QUEUE).sendMessage('queued');

  await cosmos
    .database(process.env.COSMOS_DB)
    .container(process.env.COSMOS_CONTAINER)
    .items.create(req.body);

  await secretClient.getSecret('payments-api-key');

  await sbClient.createSender(process.env.SB_QUEUE).sendMessages({ body: 'done' });

  context.res = { status: 200 };
};
