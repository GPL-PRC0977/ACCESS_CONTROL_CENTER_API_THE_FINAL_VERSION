import uuid
import re


def get_data(data):
    app_id = data.get('app_id')
    function_mode = data.get('function_mode')
    app_name = data.get('application_name')
    app_url = data.get('app_url')
    app_status = data.get('status')
    app_owner = data.get('owner')
    user = data.get('created_by', {})
    created_by = user.get('email') if isinstance(user, dict) else None

    if not all([app_id, app_name, app_url, app_owner]) or app_status is None:
        print("Missing required fields.")
        return


def get_dimensions_data(app_id, dimensions):
    dimension_list = []

    for dimension in dimensions:
        dimension_list.append({
            "dimension_id": str(uuid.uuid4()),
            "app_owner_id": app_id,
            "dimension_name": dimension,
            "status": 1
        })

    return dimension_list


def get_modules_data(app_id, modules):
    module_list = []

    for module in modules:
        module_link = module.get('link_url', '')

        sid_match = re.search(r'/d/([a-zA-Z0-9-_]+)', module_link)
        sid = sid_match.group(1) if sid_match else ''

        module_list.append({
            "module_id": str(uuid.uuid4()),
            "app_owner_id": app_id,
            "module_name": module.get('module_name', ''),
            "sid": sid,
            "url": module_link,
            "status": 1
        })

    return module_list
