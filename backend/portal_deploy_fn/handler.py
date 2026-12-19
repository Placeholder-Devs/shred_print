"""CloudFormation custom resource: publish web-portal/ to Amplify Hosting.

Create / Update: read the site zip (a CDK asset of web-portal/ without its
config.js), add a config.js built from live stack values, upload it as a
manual Amplify deployment and wait until Amplify reports it live.
Delete: nothing to do (the Amplify app itself is deleted with the stack).

Every config value is public (URLs, pool ID, app client ID): no secret, token
or document ever passes through here, and the event is never logged.
"""

from __future__ import annotations

import io
import json
import os
import time
import urllib.request
import zipfile

import boto3
from botocore.config import Config

CONFIG_FILE = "config.js"
# Keys in the hosted config.js, in this order. USE_FAKE_DATA is always false
# on the hosted site: it shows real receipts from the live API.
CONFIG_KEYS = (
    "API_URL",
    "USER_POOL_ID",
    "CLIENT_ID",
    "REGION",
    "KIOSK_DOWNLOAD_URL",
    "MAP_STYLE_URL",
    "MAP_API_KEY",
)

POLL_SEC = 5
MAX_WAIT_SEC = int(os.environ.get("PORTAL_DEPLOY_MAX_WAIT_SEC", "240"))
_DONE_OK = "SUCCEED"
_DONE_BAD = ("FAILED", "CANCELLED")

_CLIENT_CONFIG = Config(retries={"max_attempts": 5, "mode": "standard"})


def _amplify():
    return boto3.client("amplify", config=_CLIENT_CONFIG)


def _s3():
    return boto3.client("s3", config=_CLIENT_CONFIG)


def _location():
    return boto3.client("location", config=_CLIENT_CONFIG)


def _map_api_key(props: dict) -> str:
    """The portal map's Amazon Location API key (public, tiles only, referrer-locked).

    Read here at deploy time so the value never appears in the CloudFormation template.
    """
    name = props.get("MapKeyName")
    if not name:
        return ""
    return _location().describe_key(KeyName=name)["Key"]


def _upload(url: str, data: bytes) -> None:
    """PUT the site zip to the presigned URL Amplify gave us."""
    if not url.startswith("https://"):
        raise ValueError("Amplify returned a non-https upload URL")
    req = urllib.request.Request(
        url, data=data, method="PUT", headers={"Content-Type": "application/zip"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (https only, checked above)
        if resp.status // 100 != 2:
            raise RuntimeError(f"site upload failed with HTTP {resp.status}")


def build_config_js(props: dict) -> str:
    values = {k: str(props.get(k) or "") for k in CONFIG_KEYS}
    values["USE_FAKE_DATA"] = False
    for key in ("KIOSK_DOWNLOAD_URL", "MAP_STYLE_URL"):
        url = values[key]
        if url and not url.startswith("https://"):
            raise ValueError(f"{key} must be an https:// link or empty")
    body = json.dumps(values, indent=2, ensure_ascii=True)
    return (
        "// Shred Print web portal settings for the HOSTED site.\n"
        "// Generated at deploy time by the CDK stack from live values: do not edit here.\n"
        "// (web-portal/config.js in the repo is the copy for local runs.)\n"
        "// Every value here is public. Never put passwords, tokens or keys here.\n"
        f"window.SHRED_PRINT_CONFIG = Object.freeze({body});\n"
    )


def build_site_zip(asset_zip: bytes, config_js: str) -> bytes:
    """Copy the asset zip, dropping any config.js, and add the generated one."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(asset_zip)) as src, zipfile.ZipFile(
        out, "w", compression=zipfile.ZIP_DEFLATED
    ) as dst:
        names = src.namelist()
        if "index.html" not in names:
            raise ValueError("site zip has no index.html at its root")
        for info in src.infolist():
            if info.is_dir() or info.filename == CONFIG_FILE:
                continue
            dst.writestr(info.filename, src.read(info.filename))
        dst.writestr(CONFIG_FILE, config_js)
    return out.getvalue()


def _wait_for_job(amplify, app_id: str, branch: str, job_id: str) -> None:
    deadline = time.monotonic() + MAX_WAIT_SEC
    while True:
        status = amplify.get_job(appId=app_id, branchName=branch, jobId=job_id)["job"]["summary"]["status"]
        if status == _DONE_OK:
            return
        if status in _DONE_BAD:
            raise RuntimeError(f"Amplify deployment job {job_id} ended {status}")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Amplify deployment job {job_id} still {status} after {MAX_WAIT_SEC}s")
        time.sleep(POLL_SEC)


def on_event(event, _context):
    request_type = event["RequestType"]
    props = event.get("ResourceProperties", {})
    app_id = props["AppId"]
    branch = props["BranchName"]
    physical_id = f"{app_id}/{branch}"
    if request_type == "Delete":
        return {"PhysicalResourceId": event.get("PhysicalResourceId", physical_id)}

    asset = _s3().get_object(Bucket=props["AssetBucket"], Key=props["AssetKey"])["Body"].read()
    config_props = {**props, "MAP_API_KEY": _map_api_key(props)}
    site_zip = build_site_zip(asset, build_config_js(config_props))

    amplify = _amplify()
    created = amplify.create_deployment(appId=app_id, branchName=branch)
    job_id = created["jobId"]
    _upload(created["zipUploadUrl"], site_zip)
    amplify.start_deployment(appId=app_id, branchName=branch, jobId=job_id)
    _wait_for_job(amplify, app_id, branch, job_id)
    print(json.dumps({"portal_deploy": "live", "job_id": job_id, "bytes": len(site_zip)}))
    return {"PhysicalResourceId": physical_id, "Data": {"JobId": job_id}}
