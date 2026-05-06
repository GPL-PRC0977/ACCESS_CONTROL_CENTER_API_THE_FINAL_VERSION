from google.cloud import bigquery
from google.oauth2 import service_account
from google.cloud import secretmanager
from dotenv import load_dotenv
# from flask import request
import json
import requests
import sys
import os
from datetime import datetime
from shared import project_id, dataset_id

load_dotenv()

ep_key_credentials_api = None

current_directory = os.path.dirname(os.path.abspath(__file__))

PROJECT_ID = os.getenv("PROJECT_ID")

def get_credentials_from_secret(project_id: str, secret_id: str):
    secret_client = secretmanager.SecretManagerServiceClient()
    secret_name = f"projects/{project_id}/secrets/{secret_id}/versions/latest"

    response = secret_client.access_secret_version(
        request={"name": secret_name})
    service_account_info = json.loads(response.payload.data.decode("UTF-8"))

    credentials = service_account.Credentials.from_service_account_info(
        service_account_info)
    return credentials


# FOR API ENDPOINT ACCESS
ep_key_credentials_api = get_credentials_from_secret(
    PROJECT_ID, "access-control-center-api-key-reader")

# FOR BQ ACCESS READER
bq_credentials_reader = get_credentials_from_secret(
    PROJECT_ID, "access-control-center-data-reader")

# FOR BQ ACCESS WRITER
bq_credentials_writer = get_credentials_from_secret(
    PROJECT_ID, "access-control-center-data-writer")

bq_client_reader = bigquery.Client(
    credentials=bq_credentials_reader, project=bq_credentials_reader.project_id)

bq_client_writer = bigquery.Client(
    credentials=bq_credentials_writer, project=bq_credentials_writer.project_id)


def is_valid_api_key(api_key):

    api_client = bigquery.Client(
        credentials=ep_key_credentials_api, project="pgc-api-center")

    query = f"""
        SELECT 1 FROM `pgc-api-center.api_keys.keys`
        WHERE api_key = @api_key
        AND active = 1
        LIMIT 1
    """
    job_config = bigquery.QueryJobConfig(
        query_parameters=[
            bigquery.ScalarQueryParameter("api_key", "STRING", api_key)
        ]
    )
    results = api_client.query(query, job_config=job_config).result()
    return any(results)

def is_user_exist(hcm_id: str, api_key: str):
    print(f"This is the api_key from UI: {api_key}")
    if is_valid_api_key(api_key) is False:
        return print(f"error Unauthorized. Invalid API key. {api_key}")

    print(f"The HCM ID to check if it exist is: {hcm_id}")
    query_if_user_exist = f"""
        SELECT COUNT(*)
        FROM `{project_id}.{dataset_id}.admin_master`
        WHERE hcm_id = @hcm_id
        AND is_deleted = false
    """

    query_parameters = [
        bigquery.ScalarQueryParameter("hcm_id", "STRING", hcm_id),
    ]

    job_config = bigquery.QueryJobConfig(query_parameters=query_parameters)

    results = bq_client_reader.query(
        query_if_user_exist, job_config=job_config)

    count = list(results.result())[0][0]

    return count > 0


def log_api_activity(StartDate, LogTitle, Status, ErrorMessage, Remarks):
    try:
        url = f"https://dma-dev-job-logs-174874363586.us-west1.run.app"

        EndDate = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        print(
            f"Parameters being sent to log_api_activity: {StartDate}, {EndDate}, {LogTitle}, {Status}, {ErrorMessage}, {Remarks}")

        payload = {
            "data": {
                "StartDate": StartDate,
                "EndDate": EndDate,
                "LogTitle": LogTitle,
                "Status": Status,
                "ErrorMessage": ErrorMessage,
                "Remarks": Remarks
            }
        }

        response = requests.post(url, json=payload)

        if response.status_code == 200:
            print(f"API activity logged successfully: {response.text}")
        else:
            print(
                f"Failed to log API activity: {response.status_code} - {response.text}")
    except Exception as e:
        print(f"Exception during logging API activity: {e}")


def log_api_error_activity(title, e):
    StartDate = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    exc_type, exc_obj, exc_tb = sys.exc_info()
    file_name = exc_tb.tb_frame.f_code.co_filename
    line_number = exc_tb.tb_lineno

    print(f"Error occurred in file: {file_name}")
    print(f"Error occurred on line: {line_number}")
    print(f"Error message: {e}")

    log_api_activity(StartDate, title, "Failed",
                     f"Error in file {file_name} at line {line_number}", str(e))
