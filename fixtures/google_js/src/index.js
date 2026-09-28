'use strict';
const { Storage } = require('@google-cloud/storage');
const { PubSub } = require('@google-cloud/pubsub');
const { Firestore } = require('@google-cloud/firestore');
const { SecretManagerServiceClient } = require('@google-cloud/secret-manager');
const { BigQuery } = require('@google-cloud/bigquery');

const storage = new Storage();
const pubsub = new PubSub();
const firestore = new Firestore();
const secretClient = new SecretManagerServiceClient();
const bigquery = new BigQuery();

exports.ingest = async (req, res) => {
  const bucket = storage.bucket(process.env.RAW_BUCKET);
  await bucket.file(`incoming/${req.body.id}.json`).save(JSON.stringify(req.body));

  const [contents] = await storage.bucket('alps-reference-data').file('lookup.csv').download();

  await pubsub.topic(process.env.INGEST_TOPIC).publishMessage({ data: Buffer.from('ingested') });

  await firestore.collection(process.env.ORDER_COLLECTION).doc(req.body.id).set(req.body);
  const snap = await firestore.collection('audit').doc(req.body.id).get();

  res.status(200).send({ ok: true, size: contents.length, audit: snap.exists });
};

exports.report = async () => {
  await bigquery.dataset(process.env.BQ_DATASET).table('orders').getRows();
  await bigquery.query('SELECT 1');

  await secretClient.accessSecretVersion({
    name: `projects/alps-demo/secrets/${process.env.API_SECRET}/versions/latest`,
  });

  await storage.bucket(process.env.RAW_BUCKET).getFiles();
};
