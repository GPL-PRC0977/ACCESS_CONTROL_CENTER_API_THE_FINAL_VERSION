from flask import Flask, request, jsonify
from flask_cors import CORS
from google.cloud import bigquery
import os
from functions import is_valid_api_key, bq_credentials_reader, bq_credentials_writer, bq_client_reader, is_user_exist, log_api_activity, log_api_error_activity
import json
from datetime import datetime
from get_data import get_modules_data
from shared import project_id, dataset_id
from flask_cors import CORS
from rasp_lib.middleware import rasp_check_and_block

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})

current_directory = os.path.dirname(os.path.abspath(__file__))

bq_client_reader = bigquery.Client(credentials=bq_credentials_reader,
                                   project=bq_credentials_reader.project_id)

bq_client_writer = bigquery.Client(credentials=bq_credentials_writer,
                                   project=bq_credentials_writer.project_id)

@app.before_request
def security_layer():
    result = rasp_check_and_block()
    if result:
        return jsonify({"status": "error",
                            "message": "Malicious activity detected."}), 400

@app.route('/control_center/admin', methods=['POST'])
def get_admin():
    try:
        StartDate = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        api_key = request.headers.get('X-API-Key')
        params = request.get_json()
        param = params.get("param") if params else None

        if not api_key or not is_valid_api_key(api_key):
            return jsonify({"status": "error",
                            "message": "Unauthorized. Invalid API key."}), 401

        if not param:
            return jsonify({"status": "error",
                            "message": "Missing required parameter."}), 400

        query = f"""
            SELECT * FROM `{project_id}.{dataset_id}.admin_master`
            WHERE trim(username) = @param and is_deleted = false
            """

        query_parameters = [
            bigquery.ScalarQueryParameter("param", "STRING", param.strip())
        ]

        job_config = bigquery.QueryJobConfig(
            query_parameters=query_parameters)

        query_job = bq_client_reader.query(
            query, job_config=job_config)

        results = query_job.result()

        if results.total_rows == 0:
            return jsonify({"status": "error",
                            "message": "No data found for the provided parameter."}), 404

        admin_data = [dict(row) for row in results]

        print(f"Retrieved admin data: {admin_data}")


        return jsonify({
            "status": "success",
            "data": admin_data
        }), 200

    except Exception as e:
        log_api_error_activity("Control Center - Get Admin", e)
        return jsonify({
            "status": "error",
            "message": str(e)}), 500

@app.route('/control_center/save_application_data', methods=['POST'])
def save_application_data():
    try:
        StartDate = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        api_key = request.headers.get('X-API-Key')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({"status": "error",
                            "message": "Unauthorized. Invalid API key."}), 401

        save_collected_data(request.get_json())

        log_api_activity(StartDate, "Control Center - Save Application Data",
                         "Success", "", "Save Application Data API was successful")

        return jsonify({"status": "success",
                        "message": "Application saved successfully."}), 200

    except Exception as e:
        log_api_error_activity(
            "Control Center - Save Application Data", e)
        return jsonify({
            "status": "error",
            "message": str(e)}), 500


def save_collected_data(data):
    print("Trying to save data...")
    if isinstance(data, list):
        if not data:
            print("Error: Data list is empty.")
            return
        data = data[0]

    permissions = data.get('permissions', {})
    modules = data.get('modules', [])

    app_id = data.get('app_id')
    function_mode = data.get('function_mode')
    app_name = data.get('application_name')
    app_url = data.get('app_url')
    app_description = data.get('app_description')
    app_status = data.get('status', False)
    app_owner = data.get('owner')
    user = data.get('created_by', {})
    created_by = user

    print("\n===== INPUT DATA DEBUG =====")
    print(f"App ID           : {app_id}")
    print(f"Function Mode    : {function_mode}")
    print(f"App Name         : {app_name}")
    print(f"App URL          : {app_url}")
    print(f"App Description  : {app_description}")
    print(f"App Status       : {app_status}")
    print(f"App Owner        : {app_owner}")

    print(f"User Object      : {user}")
    print(f"Created By       : {created_by}")

    print("===== END INPUT DEBUG =====\n")

    if not all([app_id, app_name, app_url, app_owner]) or app_status is None:
        print("Missing required fields.")
        return

    json_modules = get_modules_data(app_id, modules)

    print(f"Modules: {json_modules}")

    query = f"""
        CALL `{project_id}.{dataset_id}.save_data`(
            @function_mode,
            @input_app_id,
            @input_app_name,
            @input_app_url,
            @input_app_description,
            @input_app_status,
            @input_app_owner,
            @input_user,
            @input_read_perm,
            @input_write_perm,
            @input_delete_perm,
            @input_upload_perm,
            @input_modules,
            @created_by
        );
    """

    job_config = bigquery.QueryJobConfig(
        query_parameters=[
            bigquery.ScalarQueryParameter(
                "function_mode", "STRING", function_mode),
            bigquery.ScalarQueryParameter(
                "input_app_id", "STRING", app_id),
            bigquery.ScalarQueryParameter(
                "input_app_name", "STRING", app_name),
            bigquery.ScalarQueryParameter(
                "input_app_url", "STRING", app_url),
            bigquery.ScalarQueryParameter(
                "input_app_description", "STRING", app_description),
            bigquery.ScalarQueryParameter(
                "input_app_status", "BOOL", app_status),
            bigquery.ScalarQueryParameter(
                "input_app_owner", "STRING", app_owner),
            bigquery.ScalarQueryParameter("input_user", "STRING", created_by),
            bigquery.ScalarQueryParameter(
                "input_read_perm", "BOOL", False),
            bigquery.ScalarQueryParameter(
                "input_write_perm", "BOOL", False),
            bigquery.ScalarQueryParameter(
                "input_delete_perm", "BOOL", False),
            bigquery.ScalarQueryParameter(
                "input_upload_perm", "BOOL", False),
            bigquery.ScalarQueryParameter(
                "input_modules", "JSON", json_modules),
            bigquery.ScalarQueryParameter("created_by", "STRING", created_by)
        ]
    )

    query_job = bq_client_writer.query(query, job_config=job_config)
    query_job.result()

    print("Stored procedure executed successfully.")


def app_master_data(val):
    app_id = val.get('app_id')
    function_mode = val.get('function_mode')
    app_name = val.get('application_name')
    app_url = val.get('app_url')
    app_status = val.get('status')
    app_owner = val.get('owner')
    user = val.get('created_by', {})
    created_by = user.get('email') if isinstance(user, dict) else None

    if not all([app_id, app_name, app_url, app_owner]) or app_status is None:
        print("Missing required fields.")
        return

    if function_mode == 'modify':
        print("Updating...")
        print(f"Application ID/Name: {app_id} - {app_name}")
        query_app_master = f"""
            UPDATE `{project_id}.{dataset_id}.app_master`
            SET
                app_name = @app_name,
                app_url = @app_url,
                app_owner = @app_owner,
                status = @status,
                updated_by = @created_by,
                date_updated = CURRENT_DATETIME()
            WHERE app_id = @app_id
        """
    else:
        print("Inserting...")
        query_app_master = f"""
            INSERT INTO `{project_id}.{dataset_id}.app_master`
            (app_id, app_name, app_url, app_owner, status, date_created, created_by)
            VALUES
            (@app_id, @app_name, @app_url, @app_owner, @status, CURRENT_DATETIME(), @created_by)
        """

    query_parameters = [
        bigquery.ScalarQueryParameter("app_id", "STRING", app_id),
        bigquery.ScalarQueryParameter("app_name", "STRING", app_name),
        bigquery.ScalarQueryParameter("app_url", "STRING", app_url),
        bigquery.ScalarQueryParameter("app_owner", "STRING", app_owner),
        bigquery.ScalarQueryParameter("status", "BOOL", app_status),
        bigquery.ScalarQueryParameter("created_by", "STRING", created_by),
    ]

    job_config = bigquery.QueryJobConfig(query_parameters=query_parameters)

    try:
        query_job = bq_client_writer.query(
            query_app_master, job_config=job_config)
        
        query_job.result()

        print("Application saved successfully.")

    except Exception as e:
        print(f"Error saving application: {e}")


@app.route('/control_center/get_app_master_data', methods=['GET', 'OPTIONS'])
def get_app_master_data():
    try:
        StartDate = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        api_key = request.headers.get('X-API-Key')

        try:
            if request.method == "OPTIONS":
                return jsonify({"message": "OK"}), 200
        
            if not api_key or not is_valid_api_key(api_key):
                return jsonify({"status": "error", "message": "Unauthorized. Invalid API key."}), 401
        except Exception as e:
            return jsonify({"status": "error", "message": f"Unauthorized. {str(e)}"}), 401

        query = f"""
            select * from `{project_id}.{dataset_id}.app_master_data_main` where deleted_status is null order by app_name
        """

        query_job = bq_client_reader.query(query)
        results = query_job.result()

        rows = [dict(row) for row in results]

        if not rows:
            return jsonify({"message": "No data found"}),200

        return jsonify(rows),200

    except Exception as e:
        log_api_error_activity(
            "Control Center - Get App Master Data", e)
        return jsonify({"error": str(e)}), 500


# @app.route('/get')
@app.route('/control_center/delete_app', methods=['POST'])
def delete_app():
    try:
        StartDate = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        api_key = request.headers.get('X-API-Key')

        if not api_key or not is_valid_api_key(api_key):
            return jsonify({"status": "error",
                            "message": "Unauthorized. Invalid API key."}), 401

        params = request.get_json()
        app_id = params.get("app_id") if params else None
        reason = params.get("reason") if params else None
        deleted_by = params.get("deleted_by") if params else None

        if not app_id:
            return jsonify({"status": "error",
                            "message": "Missing app_id parameter."}), 400

        query = f"""
            CALL `{project_id}.{dataset_id}.delete_app`(
                @input_app_id);
            """

        query_parameters = [
            bigquery.ScalarQueryParameter("input_app_id", "STRING", app_id),
            bigquery.ScalarQueryParameter("input_reason", "STRING", reason),
            bigquery.ScalarQueryParameter("deleted_by", "STRING", deleted_by),
        ]

        job_config = bigquery.QueryJobConfig(query_parameters=query_parameters)

        query_job = bq_client_writer.query(query, job_config=job_config)
        query_job.result()

        print("Application was successfully deleted.")

        log_api_activity(StartDate, "Control Center - Delete App",
                         "Success", "", "Delete App API was successful")

        return jsonify({"status": "success",
                        "message": "Application deleted successfully."}), 200

    except Exception as e:
        log_api_error_activity("Control Center - Delete App", e)
        return jsonify({"status": "error",
                        "message": str(e)}), 500


@app.route('/control_center/get_modules', methods=['POST'])
def get_modules():
    try:
        StartDate = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        api_key = request.headers.get('X-API-Key')
        data = request.get_json()
        app_id = data.get('app_id', '').strip() if data else ''

        if not api_key or not is_valid_api_key(api_key):
            return jsonify({"status": "error", "message": "Unauthorized"}), 401

        if not app_id:
            return jsonify({"status": "error", "message": "Missing app_id"}), 400

        query = f"""
        with cte_modules as (
        SELECT * FROM `{project_id}.{dataset_id}.app_modules`
                    WHERE app_owner_id = @app_id
        ),
        cte_permissions as (
        SELECT * FROM `{project_id}.{dataset_id}.app_module_permissions`
                    WHERE app_id = @app_id
        )
        select modules.*,
        to_json(array_agg(struct(permissions.permission))) as perm
        from cte_modules as modules
        left join cte_permissions as permissions
        on modules.app_owner_id = permissions.app_id
        and modules.module_name = permissions.module_name
        group by
        modules.module_id,
        modules.app_owner_id,
        modules.module_name,
        modules.sid,
        modules.status,
        modules.url
        """

        job_config = bigquery.QueryJobConfig(
            query_parameters=[bigquery.ScalarQueryParameter(
                "app_id", "STRING", app_id)]
        )

        results = bq_client_reader.query(query, job_config=job_config).result()

        if results.total_rows == 0:
            return jsonify({"status": "error", "message": "No data found"}), 404

        return jsonify({"status": "success", "data": [dict(row) for row in results]}), 200

    except Exception as e:
        log_api_error_activity("Control Center - Get Modules", e)
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route('/control_center/save_user_access', methods=['POST'])
def save_user_access():
    try:
        data = request.get_json()

        if data is None:
            return jsonify({"status": "error", "message": "Invalid JSON"}), 400

        print(json.dumps(data))

        query = f"""
            CALL `{project_id}.{dataset_id}.insert_user_access`(
            @json_payload
        );
        """

        job_config = bigquery.QueryJobConfig(
            query_parameters=[
                bigquery.ScalarQueryParameter(
                    "json_payload", "STRING", json.dumps(data)),
            ]
        )

        query_job = bq_client_writer.query(query, job_config=job_config)
        query_job.result()

        print("User access saved successfully.")
        return jsonify({"status": "success",
                        "message": "User access saved successfully."}), 200
    except Exception as e:
        print("User access saving failed.")
        return jsonify({"status": "error",
                        "message": "User access saving failed."}), 500


@app.route('/control_center/save_webapp_user_access', methods=['POST'])
def save_webapp_user_access():
    try:
        data = request.get_json()

        if data is None:
            return jsonify({"status": "error", "message": "Invalid JSON"}), 400

        print(json.dumps(data))

        query = f"""
            CALL `{project_id}.{dataset_id}.insert_webapp_user_access`(
            @json_payload
        );
        """

        job_config = bigquery.QueryJobConfig(
            query_parameters=[
                bigquery.ScalarQueryParameter(
                    "json_payload", "STRING", json.dumps(data)),
            ]
        )

        query_job = bq_client_writer.query(query, job_config=job_config)
        query_job.result()

        print("User access saved successfully.")
        return jsonify({"status": "success",
                        "message": "User access saved successfully."}), 200
    except Exception as e:
        print("User access saving failed.")
        return jsonify({"status": "error",
                        "message": "User access saving failed."}), 500


@app.route('/control_center/copy_access', methods=['POST'])
def copy_access():
    try:
        data = request.get_json()

        print(f"Received data for copying access: {data}")

        if data is None:
            return jsonify({"status": "error", "message": "Invalid JSON"}), 400

        print(json.dumps(data))

        query = f"""
            CALL `{project_id}.{dataset_id}.copy_access`(
            @p_app_id, @p_from_email, @p_to_email, @p_ticket_number, @p_app_type, @p_created_by, @p_full_name
        );
        """

        job_config = bigquery.QueryJobConfig(
            query_parameters=[
                bigquery.ScalarQueryParameter(
                    "p_app_id", "STRING", data.get("app_id", "")),
                    bigquery.ScalarQueryParameter(
                        "p_from_email", "STRING", data.get("from_email", "")),
                    bigquery.ScalarQueryParameter(
                        "p_to_email", "STRING", data.get("to_email", "")),
                    bigquery.ScalarQueryParameter(
                        "p_ticket_number", "STRING", data.get("ticket_number", "")),
                    bigquery.ScalarQueryParameter(
                        "p_app_type", "STRING", data.get("app_type", "")),
                    bigquery.ScalarQueryParameter(
                        "p_created_by", "STRING", data.get("created_by", "")),
                    bigquery.ScalarQueryParameter(
                        "p_full_name", "STRING", data.get("full_name", "")),

            ]
        )

        query_job = bq_client_writer.query(query, job_config=job_config)
        query_job.result()

        print("User access copied successfully.")
        return jsonify({"status": "success",
                        "message": "User access copied successfully."}), 200
    except Exception as e:
        print("User access copying failed.")
        return jsonify({"status": "error",
                        "message": "User access copying failed."}), 500


@app.route('/get_all_employees', methods=['POST'])
def get_all_employees():
    try:
        print("Getting all employee records.")

        query = """
            SELECT
            EmployeeID as hcm_id,
            FullName as full_name,
            EmployeeEmail as email,
            CostCode as sbu,
            Position as job_position,
            DateEffectiveFrom,
            RelievingDate
            FROM `pgc-human-resources.ds_dev.employee_master` 
            WHERE RelievingDate IS NULL
        """

        query_job = bq_client_reader.query(query)
        results = query_job.result()

        rows = [dict(row) for row in results]

        if not rows:
            return jsonify({"message": "No data found"})

        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)})


def format_date(value):
    if value is None:
        return ""

    # If BigQuery returns a datetime.date object
    if isinstance(value, (datetime,)):
        return value.strftime("%m/%d/%Y")

    # If BigQuery returns a date string
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value)
            return dt.strftime("%m/%d/%Y")
        except Exception:
            return value

    return value


@app.route('/control_center/get_user_dashboard', methods=['GET'])
def get_user_dashboard():
    try:
        print("Getting user dashboard data.")

        api_key = request.headers.get('X-API-Key')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        query = f"""
            SELECT
            app_id,
            email,
            brand_concept,
            template,
            brand_store_owner,
            brand_or_concept_store,
            permission_status,
            requested_permission,
            lock_permission,
            unlock_permission,
            FORMAT_TIMESTAMP('%m/%d/%Y', effective_from) AS effective_from,
            FORMAT_TIMESTAMP('%m/%d/%Y', effective_to) AS effective_to,
            permission_in_effect,
            url,
            sid,
            year,
            version,
            FORMAT_TIMESTAMP('%m/%d/%Y', datecreated) AS datecreated
            FROM
            `{project_id}.{dataset_id}.user_master_dashboard`
            ORDER BY email ASC
        """

        query_job = bq_client_reader.query(query)
        results = query_job.result()
        rows = [dict(row.items()) for row in results]
        if not rows:
            return jsonify({"message": "No data found"}), 404

        return jsonify(rows), 200

    except Exception as e:
        print("ERROR:", e)
        return jsonify({"error": str(e)}), 500


@app.route('/control_center/get_home_dashboard', methods=['GET'])
def get_home_dashboard():
    try:
        print("Getting home dashboard data.")

        api_key = request.headers.get('X-API-Key')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        query = f"""
            SELECT *
            FROM `{project_id}.{dataset_id}.home_application_master_dashboard`
        """

        query_job = bq_client_reader.query(query)
        results = query_job.result()
        rows = [dict(row.items()) for row in results]
        if not rows:
            return jsonify({"message": "No data found"}), 404

        return jsonify(rows), 200

    except Exception as e:
        print("ERROR:", e)
        return jsonify({"error": str(e)}), 500


@app.route('/control_center/get_user_dashboard_master', methods=['GET', 'POST'])
def get_user_dashboard_master():
    try:
        print("Getting user dashboard data.")

        api_key = request.headers.get('X-API-Key')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        app_id = request.args.get('app_id')
        if not app_id:
            return jsonify({"status": "error", "message": "app_id is required."}), 400

        query = f"""
                SELECT * FROM `{project_id}.{dataset_id}.active_user_access`
                where app_id = @app_id
                order by email asc
        """

        query_parameters = []
        if 'app_id' in request.args:
            query_parameters.append(bigquery.ScalarQueryParameter(
                "app_id", "STRING", app_id))

        query_job = bq_client_reader.query(query, job_config=bigquery.QueryJobConfig(
            query_parameters=query_parameters))
        results = query_job.result()
        rows = [dict(row.items()) for row in results]
        if not rows:
            return jsonify({"message": "No data found"}), 404

        return jsonify(rows), 200

    except Exception as e:
        print("ERROR:", e)
        return jsonify({"error": str(e)}), 500


@app.route('/control_center/get_app_details', methods=['GET'])
def get_app_details():
    try:
        api_key = request.headers.get('X-API-Key')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        print("Getting application detials...")

        app_id = request.args.get('app_id')
        if not app_id:
            return jsonify({"status": "error", "message": "Missing app_id"}), 400

        query = f"""
            SELECT * FROM `{project_id}.{dataset_id}.app_details` where app_id = @app_id
        """

        query_parameters = []
        query_parameters.append(bigquery.ScalarQueryParameter(
            "app_id", "STRING", app_id))

        query_job = bq_client_reader.query(query, job_config=bigquery.QueryJobConfig(
            query_parameters=query_parameters))
        results = query_job.result()

        rows = [dict(row) for row in results]

        if not rows:
            return jsonify({"message": "No data found"})

        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)})


@app.route('/control_center/get_user_access_details', methods=['GET'])
def get_user_access_details():
    try:
        api_key = request.headers.get('X-API-KEY')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        print("Getting application detials...")

        app_id = request.args.get('app_id')
        email = request.args.get('email')

        if not app_id:
            return jsonify({"status": "error", "message": "Missing app id"}), 400
        if not email:
            return jsonify({"status": "error", "message": "Missing email"}), 400

        query = f"""
            CALL `{project_id}.{dataset_id}.get_user_access_and_modules`(@app_id, @email)
        """

        query_parameters = [
            bigquery.ScalarQueryParameter("app_id", "STRING", app_id),
            bigquery.ScalarQueryParameter("email", "STRING", email)
        ]

        query_job = bq_client_reader.query(query, job_config=bigquery.QueryJobConfig(
            query_parameters=query_parameters))
        results = query_job.result()

        rows = [dict(row) for row in results]

        print(f"Results: {rows}")

        if not rows:
            return jsonify({"message": "No data found"})

        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)})


@app.route('/control_center/get_webapp_user_access_details', methods=['GET'])
def get_webapp_user_access_details():
    try:
        api_key = request.headers.get('X-API-KEY')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        print("Getting application details...")

        app_id = request.args.get('app_id')
        email = request.args.get('email')

        if not app_id:
            return jsonify({"status": "error", "message": "Missing app id"}), 400
        if not email:
            return jsonify({"status": "error", "message": "Missing email"}), 400

        query = f"""
            CALL `{project_id}.{dataset_id}.get_webapp_user_access_and_modules`(@selected_app_id, @user_email)
        """

        query_parameters = [
            bigquery.ScalarQueryParameter("selected_app_id", "STRING", app_id),
            bigquery.ScalarQueryParameter("user_email", "STRING", email)
        ]

        query_job = bq_client_reader.query(query, job_config=bigquery.QueryJobConfig(
            query_parameters=query_parameters))
        results = query_job.result()

        rows = [dict(row) for row in results]

        print(f"Results: {rows}")

        if not rows:
            return jsonify({"message": "No data found"})

        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)})


@app.route('/control_center/get_existing_user', methods=['GET'])
def get_existing_user():
    try:
        api_key = request.headers.get('X-API-KEY')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        print("Getting application details...")

        app_id = request.args.get('app_id')

        if not app_id:
            return jsonify({"status": "error", "message": "Missing app id"}), 400

        query = f"""
            SELECT distinct email FROM `{project_id}.{dataset_id}.app_access_master_header`
            where status in ('true','active') and app_id = @selected_app_id
        """

        query_parameters = [
            bigquery.ScalarQueryParameter("selected_app_id", "STRING", app_id)
        ]

        query_job = bq_client_reader.query(query, job_config=bigquery.QueryJobConfig(
            query_parameters=query_parameters))
        results = query_job.result()

        rows = [dict(row) for row in results]

        if not rows:
            return jsonify([])

        print(f"Results: {rows}")
        return jsonify(rows)

    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/control_center/search_hcm_id', methods=['POST'])
def search_administrator():
    try:
        StartDate = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        api_key = request.headers.get('X-API-Key')
        print(f"This is the received api_key from UI: {api_key}")

        if is_valid_api_key(api_key) is False:
            return print(f"error Unauthorized. Invalid API key. {api_key}")

        data = request.get_json()
        print(f"This is data variable was:{data}")

        hcm_id = data['result']

        if is_user_exist(hcm_id, api_key):
            response = {
                "status": "error",
                "message": "User already exist and enrolled...",
                "result": []
            }
            print(response)
            return (response)

        print(f"The user input of HCM ID was:{hcm_id}")

        query = f"""SELECT 
                    EmployeeID as hcm_id,
                    FullName as full_name,
                    EmployeeEmail as email,
                    CostCode as sbu,
                    Position as job_position,
                    RelievingDate
            FROM `pgc-human-resources.ds_dev.employee_master` 
            WHERE 1=1 
             AND EmployeeID = @data
             AND OUname = 'PRC-Information and Communication Technology'
             AND RelievingDate IS NULL"""

        query_parameters = []
        if data:
            query_parameters.append(bigquery.ScalarQueryParameter(
                "data", "STRING", f"{hcm_id}"))

        query_job = bq_client_reader.query(query, job_config=bigquery.QueryJobConfig(
            query_parameters=query_parameters))
        results = query_job.result()

        rows = [dict(row) for row in results]
        print(f"This is the retrieved result from BQ: {rows}")

        if not rows:

            response = {
                "status": "error",
                "message": "User not found",
                "result": rows
            }
            print(response)
            return jsonify(response), 404

        else:

            response = {
                "status": "success",
                "message": "Data will be loaded in textboxes....",
                "result": rows
            }

            print(response)

            return jsonify(response), 200


    except Exception as e:
        log_api_error_activity("Control Center - Search HCM ID", e)


@app.route('/control_center/enroll_admin', methods=['POST'])
def enroll_admin():
    try:
        data = request.get_json()

        if data is None:
            return jsonify({"status": "error", "message": "Invalid JSON"}), 400

        print(json.dumps(data))

        query = f"""
            CALL `{project_id}.{dataset_id}.enroll_admin_access`(
            @json_payload
        );
        """

        job_config = bigquery.QueryJobConfig(
            query_parameters=[
                bigquery.ScalarQueryParameter(
                    "json_payload", "STRING", json.dumps(data)),
            ]
        )

        query_job = bq_client_writer.query(query, job_config=job_config)
        query_job.result()

        return jsonify({"status": "success",
                        "message": "User access saved successfully."}), 200
    except Exception as e:
        return jsonify({"status": "error",
                        "message": "User access saving failed."}), 500


@app.route('/control_center/get_admin_master', methods=['GET', 'OPTIONS'])
def get_admin_master():
    try:
        if request.method == "OPTIONS":
            return jsonify({"message": "OK"}), 200

        api_key = request.headers.get('X-API-Key')

        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        query = f"""
            select * 
            from `{project_id}.{dataset_id}.admin_master` 
            where deleted_date is null 
            order by email
        """

        query_job = bq_client_reader.query(query)
        results = query_job.result()

        rows = [dict(row) for row in results]

        if not rows:
            return jsonify({"message": "No data found"}), 200

        return jsonify(rows), 200

    except Exception as e:
        log_api_error_activity(
            "Control Center - Get App Master Data", e)
        return jsonify({"error": str(e)}), 500


@app.route('/control_center/get_admin_details', methods=['GET'])
def get_admin_details():
    try:
        api_key = request.headers.get('X-API-KEY')
        if not api_key or not is_valid_api_key(api_key):
            return jsonify({
                "status": "error",
                "message": "Unauthorized. Invalid API key."
            }), 401

        print("Getting administrator details...")

        admin_id = request.args.get('admin_id')

        if not admin_id:
            return jsonify({"status": "error", "message": "Missing app id"}), 400

        query = f"""
            SELECT *,format_date('%Y-%m-%d', DATE(access_start_date)) as start_date,format_date('%Y-%m-%d', DATE(access_end_date)) as end_date FROM `{project_id}.{dataset_id}.admin_master`
            where hcm_id = @admin_id
        """

        query_parameters = [
            bigquery.ScalarQueryParameter("admin_id", "STRING", admin_id)
        ]

        query_job = bq_client_reader.query(query, job_config=bigquery.QueryJobConfig(
            query_parameters=query_parameters))
        results = query_job.result()

        rows = [dict(row) for row in results]

        if not rows:
            return jsonify([])

        print(f"Results: {rows}")
        return jsonify(rows)

    except Exception as e:
        return jsonify({"error": str(e)})


if __name__ == '__main__':
    app.run(debug=False, port=int(os.getenv("PORT", 5001)))
