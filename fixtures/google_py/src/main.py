import os

from google.cloud import bigquery, firestore, pubsub_v1, secretmanager, storage

storage_client = storage.Client()
publisher = pubsub_v1.PublisherClient()
db = firestore.Client()
secrets = secretmanager.SecretManagerServiceClient()
bq = bigquery.Client()

RAW_BUCKET = os.environ["RAW_BUCKET"]
ORDER_COLLECTION = os.environ["ORDER_COLLECTION"]


def ingest(request):
    payload = request.get_json()
    bucket = storage_client.bucket(RAW_BUCKET)
    bucket.blob("incoming/{}.json".format(payload["id"])).upload_from_string("{}")

    storage_client.bucket("alps-reference-data").blob("lookup.csv").download_as_bytes()

    topic = publisher.topic_path("alps-demo", os.environ["INGEST_TOPIC"])
    publisher.publish(topic, b"ingested")

    db.collection(ORDER_COLLECTION).document(payload["id"]).set(payload)
    db.collection("audit").document(payload["id"]).get()
    return {"ok": True}


def report(request):
    bq.query("SELECT 1")
    bq.dataset(os.environ["BQ_DATASET"]).table("orders")
    secrets.access_secret_version(
        name="projects/alps-demo/secrets/{}/versions/latest".format(os.environ["API_SECRET"])
    )
    storage_client.list_blobs(RAW_BUCKET)
    return {"ok": True}
