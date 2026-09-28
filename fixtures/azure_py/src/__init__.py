import os

from azure.cosmos import CosmosClient
from azure.keyvault.secrets import SecretClient
from azure.servicebus import ServiceBusClient
from azure.storage.blob import BlobServiceClient
from azure.storage.queue import QueueServiceClient

blob_service = BlobServiceClient.from_connection_string(os.environ["STORAGE_CONNECTION"])
queue_service = QueueServiceClient.from_connection_string(os.environ["STORAGE_CONNECTION"])
cosmos = CosmosClient.from_connection_string(os.environ["COSMOS_CONNECTION"])
secret_client = SecretClient(vault_url=os.environ["VAULT_URL"], credential=None)
sb_client = ServiceBusClient.from_connection_string(os.environ["SERVICEBUS_CONNECTION"])


def main(req):
    body = req.get_json()
    container = blob_service.get_container_client(os.environ["UPLOAD_CONTAINER"])
    container.get_blob_client("incoming/{}.json".format(body["id"])).upload_blob("{}")

    blob_service.get_container_client("reference-data").get_blob_client(
        "lookup.csv"
    ).download_blob()

    queue_service.get_queue_client(os.environ["WORK_QUEUE"]).send_message("queued")

    cosmos.get_database_client(os.environ["COSMOS_DB"]).get_container_client(
        os.environ["COSMOS_CONTAINER"]
    ).create_item(body)

    secret_client.get_secret("payments-api-key")

    sb_client.get_queue_sender(os.environ["SB_QUEUE"]).send_messages("done")
    return {"status": 200}
