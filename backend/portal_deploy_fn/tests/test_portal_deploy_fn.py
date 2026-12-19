"""Tests for PortalDeployFn: the custom resource that publishes web-portal/ to Amplify."""

import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

BACKEND_DIR = str(Path(__file__).resolve().parents[2])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from portal_deploy_fn import handler  # noqa: E402

PROPS = {
    "AppId": "d1example",
    "BranchName": "main",
    "AssetBucket": "cdk-assets-bucket",
    "AssetKey": "site.zip",
    "API_URL": "https://abc123.execute-api.ap-south-1.amazonaws.com",
    "USER_POOL_ID": "ap-south-1_Example",
    "CLIENT_ID": "exampleclientid",
    "REGION": "ap-south-1",
    "KIOSK_DOWNLOAD_URL": "",
    "MAP_STYLE_URL": "https://maps.geo.ap-south-1.amazonaws.com/v2/styles/Standard/descriptor",
    "MapKeyName": "TestStack-portal-map",
}


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def _config_values(config_js: str) -> dict:
    start = config_js.index("Object.freeze(") + len("Object.freeze(")
    return json.loads(config_js[start : config_js.rindex(");")])


SITE = {
    "index.html": "<html>home</html>",
    "audit.html": "<html>audit</html>",
    "js/audit.js": "// audit",
    "config.js": "window.SHRED_PRINT_CONFIG = Object.freeze({USE_FAKE_DATA: true});",
}


class _Body:
    def __init__(self, data):
        self._data = data

    def read(self):
        return self._data


class _S3:
    def __init__(self, data):
        self.data = data
        self.calls = []

    def get_object(self, Bucket, Key):
        self.calls.append((Bucket, Key))
        return {"Body": _Body(self.data)}


class _Amplify:
    def __init__(self, statuses):
        self.statuses = list(statuses)
        self.calls = []

    def create_deployment(self, appId, branchName):
        self.calls.append(("create", appId, branchName))
        return {"jobId": "7", "zipUploadUrl": "https://upload.example/presigned"}

    def start_deployment(self, appId, branchName, jobId):
        self.calls.append(("start", appId, branchName, jobId))
        return {}

    def get_job(self, appId, branchName, jobId):
        self.calls.append(("get_job", jobId))
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        return {"job": {"summary": {"status": status}}}


class _Location:
    def __init__(self):
        self.calls = []

    def describe_key(self, KeyName):
        self.calls.append(KeyName)
        return {"Key": "v1.public.example-map-key", "KeyName": KeyName}


@pytest.fixture
def fakes(monkeypatch):
    s3 = _S3(_zip(SITE))
    amp = _Amplify(["PENDING", "RUNNING", "SUCCEED"])
    uploads = []
    monkeypatch.setattr(handler, "_s3", lambda: s3)
    monkeypatch.setattr(handler, "_amplify", lambda: amp)
    geo = _Location()
    monkeypatch.setattr(handler, "_location", lambda: geo)
    monkeypatch.setattr(handler, "_upload", lambda url, data: uploads.append((url, data)))
    monkeypatch.setattr(handler, "POLL_SEC", 0)
    return s3, amp, uploads


def test_hosted_config_uses_live_values_and_real_data():
    props = {**PROPS, "MAP_API_KEY": "v1.public.example-map-key"}
    values = _config_values(handler.build_config_js(props))
    assert values["USE_FAKE_DATA"] is False
    for key in handler.CONFIG_KEYS:
        assert values[key] == props[key]
    assert "MapKeyName" not in values and "AssetBucket" not in values


def test_map_style_url_must_be_https():
    with pytest.raises(ValueError):
        handler.build_config_js({**PROPS, "MAP_STYLE_URL": "http://maps.example/style"})


def test_kiosk_download_url_must_be_https():
    with pytest.raises(ValueError):
        handler.build_config_js({**PROPS, "KIOSK_DOWNLOAD_URL": "http://example.com/kiosk.exe"})
    url = "https://github.com/example/releases/download/v1/kiosk.exe"
    assert _config_values(handler.build_config_js({**PROPS, "KIOSK_DOWNLOAD_URL": url}))["KIOSK_DOWNLOAD_URL"] == url


def test_site_zip_replaces_repo_config_and_keeps_every_other_file():
    out = handler.build_site_zip(_zip(SITE), "GENERATED")
    with zipfile.ZipFile(io.BytesIO(out)) as z:
        assert sorted(z.namelist()) == sorted(SITE)
        assert z.read("config.js") == b"GENERATED"
        assert z.read("js/audit.js") == b"// audit"


def test_site_zip_without_index_is_rejected():
    with pytest.raises(ValueError):
        handler.build_site_zip(_zip({"audit.html": "x"}), "GENERATED")


def test_create_uploads_starts_and_waits_until_live(fakes):
    s3, amp, uploads = fakes
    result = handler.on_event({"RequestType": "Create", "ResourceProperties": PROPS}, None)
    assert result == {"PhysicalResourceId": "d1example/main", "Data": {"JobId": "7"}}
    assert s3.calls == [("cdk-assets-bucket", "site.zip")]
    assert [c[0] for c in amp.calls] == ["create", "start", "get_job", "get_job", "get_job"]
    (url, data), = uploads
    assert url == "https://upload.example/presigned"
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        values = _config_values(z.read("config.js").decode())
    assert values["USE_FAKE_DATA"] is False
    assert values["MAP_API_KEY"] == "v1.public.example-map-key", "key read at deploy time"
    assert "example-map-key" not in json.dumps(result), "key value not returned to CloudFormation"


def test_update_redeploys_with_same_physical_id(fakes):
    _, amp, uploads = fakes
    event = {"RequestType": "Update", "PhysicalResourceId": "d1example/main", "ResourceProperties": PROPS}
    assert handler.on_event(event, None)["PhysicalResourceId"] == "d1example/main"
    assert len(uploads) == 1


def test_failed_amplify_job_fails_the_deploy(fakes):
    _, amp, _ = fakes
    amp.statuses = ["RUNNING", "FAILED"]
    with pytest.raises(RuntimeError, match="FAILED"):
        handler.on_event({"RequestType": "Create", "ResourceProperties": PROPS}, None)


def test_stuck_job_times_out(fakes, monkeypatch):
    _, amp, _ = fakes
    amp.statuses = ["RUNNING"]
    monkeypatch.setattr(handler, "MAX_WAIT_SEC", 0)
    with pytest.raises(TimeoutError):
        handler.on_event({"RequestType": "Create", "ResourceProperties": PROPS}, None)


def test_delete_touches_nothing(fakes):
    s3, amp, uploads = fakes
    event = {"RequestType": "Delete", "PhysicalResourceId": "d1example/main", "ResourceProperties": PROPS}
    assert handler.on_event(event, None) == {"PhysicalResourceId": "d1example/main"}
    assert not s3.calls and not amp.calls and not uploads


def test_upload_refuses_plain_http():
    with pytest.raises(ValueError):
        handler._upload("http://upload.example/presigned", b"zip")


def test_no_map_key_name_means_empty_key(fakes, monkeypatch):
    props = {k: v for k, v in PROPS.items() if k != "MapKeyName"}
    assert handler._map_api_key(props) == ""
