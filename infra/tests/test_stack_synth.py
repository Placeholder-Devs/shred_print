"""CDK synth assertions for ZeroTraceStack (delta-spec guardrails)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

cdk = pytest.importorskip("aws_cdk")

REPO_ROOT = Path(__file__).resolve().parents[2]
for p in (str(REPO_ROOT), str(REPO_ROOT / "infra")):
    if p not in sys.path:
        sys.path.insert(0, p)

from zerotrace_stack import ZeroTraceStack  # noqa: E402


def _synth(context: dict | None = None) -> dict:
    app = cdk.App(context=context or {})
    ZeroTraceStack(
        app,
        "TestZeroTraceStack",
        env=cdk.Environment(account="123456789012", region="ap-south-1"),
    )
    return app.synth().get_stack_by_name("TestZeroTraceStack").template


def _of_type(template: dict, type_name: str) -> list[dict]:
    return [r for r in template["Resources"].values() if r["Type"] == type_name]


def _app_functions(template: dict) -> list[dict]:
    return [
        f
        for f in _of_type(template, "AWS::Lambda::Function")
        if f["Properties"].get("Handler", "").endswith(".lambda_handler")
        and f["Properties"]["Handler"].split(".")[0] in ("api_fn", "ws_router_fn")
    ]


def _route_keys(template: dict) -> set[str]:
    return {r["Properties"]["RouteKey"] for r in _of_type(template, "AWS::ApiGatewayV2::Route")}


def test_zipped_python_lambdas_no_ecr_no_reserved_concurrency() -> None:
    template = _synth()
    fns = _app_functions(template)
    assert len(fns) == 2
    for fn in fns:
        props = fn["Properties"]
        assert props["Runtime"] == "python3.12"
        assert props.get("PackageType", "Zip") == "Zip"
        assert "ImageUri" not in props.get("Code", {})
        assert "ReservedConcurrentExecutions" not in props
    assert not _of_type(template, "AWS::Lambda::Version"), "no provisioned concurrency"
    assert "ECR" not in json.dumps(template["Resources"]).upper().replace("SECRET", "")


def test_defaults_phone_only_vault_and_print_ttl() -> None:
    template = _synth()
    routes = _route_keys(template)
    assert "POST /v1/presign/vault" not in routes
    assert "POST /v1/presign/ephemeral" in routes
    assert "kiosk-pubkey" in routes

    api_env = next(
        f["Properties"]["Environment"]["Variables"]
        for f in _app_functions(template)
        if f["Properties"]["Handler"].startswith("api_fn")
    )
    assert api_env["DEFAULT_PRINT_TTL_SEC"] == "60"
    assert api_env["ENABLE_CLOUD_VAULT"] == "false"
    assert api_env["ALLOW_DEV_AUTH"] == "true"
    # Dev mode: no JWT authorizer on routes.
    assert not _of_type(template, "AWS::ApiGatewayV2::Authorizer")


def test_context_flags_enable_vault_ttl_and_jwt_authorizer() -> None:
    template = _synth({"printTtlSec": "45", "enableCloudVault": "true", "allow_dev_auth": "false"})
    assert "POST /v1/presign/vault" in _route_keys(template)

    authorizers = _of_type(template, "AWS::ApiGatewayV2::Authorizer")
    assert len(authorizers) == 1
    assert authorizers[0]["Properties"]["AuthorizerType"] == "JWT"

    for route in _of_type(template, "AWS::ApiGatewayV2::Route"):
        key = route["Properties"]["RouteKey"]
        if key.startswith(("GET ", "POST ")):
            if key == "GET /health":
                assert route["Properties"].get("AuthorizationType", "NONE") == "NONE"
            else:
                assert route["Properties"]["AuthorizationType"] == "JWT", key

    api_env = next(
        f["Properties"]["Environment"]["Variables"]
        for f in _app_functions(template)
        if f["Properties"]["Handler"].startswith("api_fn")
    )
    assert api_env["DEFAULT_PRINT_TTL_SEC"] == "45"
    assert api_env["ENABLE_CLOUD_VAULT"] == "true"


def test_auth_avp_logical_ids_unchanged() -> None:
    template = _synth()
    ids = template["Resources"].keys()
    assert any(i.startswith("AuthAvpUserPool") for i in ids)
    assert any(i.startswith("AuthAvpPolicyStore") for i in ids)


def _state_machine_definition(template: dict) -> dict:
    sm = _of_type(template, "AWS::StepFunctions::StateMachine")
    assert len(sm) == 1
    parts = sm[0]["Properties"]["DefinitionString"]["Fn::Join"][1]
    # CDK splices resource ARNs into JSON strings; stand in plain text for them.
    return json.loads("".join(p if isinstance(p, str) else "REF" for p in parts))


def test_shredder_workflow_wiring() -> None:
    template = _synth()
    sm = _of_type(template, "AWS::StepFunctions::StateMachine")[0]["Properties"]
    assert sm["StateMachineType"] == "STANDARD"

    states = _state_machine_definition(template)["States"]
    register = states["RegisterShredToken"]
    assert register["Resource"].endswith(":states:::lambda:invoke.waitForTaskToken")
    assert register["TimeoutSecondsPath"] == "$.wait_seconds"
    catches = {tuple(c["ErrorEquals"]): c["Next"] for c in register["Catch"]}
    assert catches[("States.Timeout",)] == "ReasonTimeout"
    assert catches[("States.ALL",)] == "WaitOutTtl"
    # Every path ends in the shred.
    assert states["ReasonFromSignal"]["Next"] == "Shred"
    assert states["ReasonTimeout"]["Next"] == "Shred"
    assert states["WaitOutTtl"]["Next"] == "ReasonTimeout"
    assert states["Shred"]["Next"] == "Shredded"
    assert any(r["ErrorEquals"] == ["States.ALL"] for r in states["Shred"]["Retry"])


def test_shredder_functions_and_stream_trigger() -> None:
    template = _synth()
    fns = {
        f["Properties"]["Handler"]: f["Properties"]
        for f in _of_type(template, "AWS::Lambda::Function")
        if "Handler" in f["Properties"]
    }
    for handler in ("shredder_fn.handler.lambda_handler", "shredder_fn.trigger.lambda_handler"):
        assert fns[handler]["Runtime"] == "python3.12"
        assert "ReservedConcurrentExecutions" not in fns[handler]
    assert "STATE_MACHINE_ARN" in fns["shredder_fn.trigger.lambda_handler"]["Environment"]["Variables"]

    table = _of_type(template, "AWS::DynamoDB::Table")[0]["Properties"]
    assert table["StreamSpecification"] == {"StreamViewType": "NEW_AND_OLD_IMAGES"}

    esm = _of_type(template, "AWS::Lambda::EventSourceMapping")
    assert len(esm) == 1
    props = esm[0]["Properties"]
    assert props["FunctionResponseTypes"] == ["ReportBatchItemFailures"]
    pattern = json.loads(props["FilterCriteria"]["Filters"][0]["Pattern"])
    assert pattern == {"dynamodb": {"Keys": {"pk": {"S": [{"prefix": "SESSION#"}]}, "sk": {"S": ["META"]}}}}

    # The shredder may only delete under ephemeral/, never vault/.
    policies = json.dumps(_of_type(template, "AWS::IAM::Policy"))
    assert "vault/" not in policies
    assert "ephemeral/*" in policies


def _kms_actions_by_handler(template: dict) -> dict[str, set[str]]:
    """Which KMS actions each Lambda's role may call."""
    role_actions: dict[str, set[str]] = {}
    for pol in _of_type(template, "AWS::IAM::Policy"):
        props = pol["Properties"]
        acts: set[str] = set()
        for st in props["PolicyDocument"]["Statement"]:
            a = st["Action"]
            acts.update(x for x in ([a] if isinstance(a, str) else a) if x.startswith("kms:"))
        for role in props.get("Roles", []):
            role_actions.setdefault(role["Ref"], set()).update(acts)
    out = {}
    for f in _of_type(template, "AWS::Lambda::Function"):
        props = f["Properties"]
        if "Handler" in props:
            out[props["Handler"]] = role_actions.get(props["Role"]["Fn::GetAtt"][0], set())
    return out


def test_receipt_signing_key_and_least_privilege() -> None:
    template = _synth()
    keys = _of_type(template, "AWS::KMS::Key")
    assert len(keys) == 1
    key = keys[0]
    assert key["Properties"]["KeySpec"] == "ECC_NIST_P256"
    assert key["Properties"]["KeyUsage"] == "SIGN_VERIFY"
    assert key["Properties"]["PendingWindowInDays"] == 7
    assert key["DeletionPolicy"] == "Delete"

    actions = _kms_actions_by_handler(template)
    assert actions["shredder_fn.handler.lambda_handler"] == {"kms:Sign"}
    assert actions["api_fn.handler.lambda_handler"] == {"kms:GetPublicKey"}
    assert actions["ws_router_fn.handler.lambda_handler"] == set()
    assert actions["shredder_fn.trigger.lambda_handler"] == set()

    fns = {f["Properties"]["Handler"]: f["Properties"] for f in _of_type(template, "AWS::Lambda::Function") if "Handler" in f["Properties"]}
    for handler in ("api_fn.handler.lambda_handler", "shredder_fn.handler.lambda_handler"):
        assert "RECEIPT_KEY_ID" in fns[handler]["Environment"]["Variables"]

    routes = _route_keys(template)
    assert "GET /v1/sessions/{session_id}/receipt" in routes
    assert "GET /v1/receipts/public-key" in routes


def _amplify_origin(template: dict) -> dict:
    app_id = next(k for k, v in template["Resources"].items() if v["Type"] == "AWS::Amplify::App")
    return {"Fn::Join": ["", ["https://main.", {"Fn::GetAtt": [app_id, "DefaultDomain"]}]]}


def test_http_api_cors_for_web_portal() -> None:
    template = _synth()
    api = _of_type(template, "AWS::ApiGatewayV2::Api")
    cors = next(a["Properties"]["CorsConfiguration"] for a in api if a["Properties"].get("ProtocolType") == "HTTP")
    assert cors["AllowOrigins"] == ["http://localhost:8080", _amplify_origin(template)]
    assert set(cors["AllowMethods"]) == {"GET", "POST", "OPTIONS"}
    assert set(cors["AllowHeaders"]) == {"Authorization", "Content-Type"}

    template = _synth({"portalOrigins": "http://localhost:8080, https://portal.example.com"})
    api = _of_type(template, "AWS::ApiGatewayV2::Api")
    cors = next(a["Properties"]["CorsConfiguration"] for a in api if a["Properties"].get("ProtocolType") == "HTTP")
    assert cors["AllowOrigins"] == ["http://localhost:8080", "https://portal.example.com", _amplify_origin(template)]
    ws = next(a for a in api if a["Properties"].get("ProtocolType") == "WEBSOCKET")
    assert "CorsConfiguration" not in ws["Properties"]


def test_location_geofences_and_least_privilege() -> None:
    template = _synth()
    colls = _of_type(template, "AWS::Location::GeofenceCollection")
    assert len(colls) == 1
    assert colls[0]["Properties"]["CollectionName"] == "TestZeroTraceStack-kiosks"
    assert colls[0]["DeletionPolicy"] == "Delete"
    assert "POST /v1/sessions/{session_id}/location" in _route_keys(template)
    # On-device geofencing: the Android app calls this route (docs/TECHNICAL_REFERENCE.md §3). Without it
    # API Gateway answers 404 and the phone always shows "Location Unverified".
    assert "GET /v1/sessions/{session_id}/geofence" in _route_keys(template)
    # The per-kiosk lookup is not exposed: any signed-in account could read a shop's
    # location by kiosk ID, and no client calls it.
    assert not any(k.endswith("/v1/kiosks/{kiosk_id}/geofence") for k in _route_keys(template))

    geo_by_role: dict[str, set[str]] = {}
    for pol in _of_type(template, "AWS::IAM::Policy"):
        for st in pol["Properties"]["PolicyDocument"]["Statement"]:
            acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            for role in pol["Properties"].get("Roles", []):
                geo_by_role.setdefault(role["Ref"], set()).update(a for a in acts if a.startswith("geo:"))
    fns = {f["Properties"]["Handler"]: f["Properties"] for f in _of_type(template, "AWS::Lambda::Function") if "Handler" in f["Properties"]}
    for handler, props in fns.items():
        actions = geo_by_role.get(props["Role"]["Fn::GetAtt"][0], set())
        if handler.startswith("api_fn"):
            expected = {"geo:GetGeofence", "geo:PutGeofence"}
        elif handler.startswith("portal_deploy_fn"):
            expected = {"geo:DescribeKey"}
        else:
            expected = set()
        assert actions == expected, handler
    assert "GEOFENCE_COLLECTION" in fns["api_fn.handler.lambda_handler"]["Environment"]["Variables"]


def test_dead_letter_queues_sweep_and_failed_workflow_rule() -> None:
    template = _synth()
    queues = _of_type(template, "AWS::SQS::Queue")
    assert len(queues) == 3
    for q in queues:
        assert q["DeletionPolicy"] == "Delete"
        assert q["Properties"]["MessageRetentionPeriod"] == 14 * 24 * 3600

    esm = _of_type(template, "AWS::Lambda::EventSourceMapping")[0]["Properties"]
    assert "OnFailure" in esm["DestinationConfig"], "stream records that keep failing go to a DLQ"

    rules = _of_type(template, "AWS::Events::Rule")
    sweep = next(r["Properties"] for r in rules if r["Properties"].get("ScheduleExpression"))
    assert sweep["ScheduleExpression"] == "rate(1 hour)"
    target = sweep["Targets"][0]
    assert json.loads(target["Input"]) == {"action": "sweep"}
    assert target["RetryPolicy"]["MaximumRetryAttempts"] == 0
    assert "DeadLetterConfig" in target

    failed = next(r["Properties"] for r in rules if "EventPattern" in r["Properties"])
    assert failed["EventPattern"]["source"] == ["aws.states"]
    assert set(failed["EventPattern"]["detail"]["status"]) == {"FAILED", "TIMED_OUT", "ABORTED"}


def test_alarms_dashboard_and_alerts_topic() -> None:
    template = _synth()
    alarms = _of_type(template, "AWS::CloudWatch::Alarm")
    assert len(alarms) == 8  # 3 DLQs + 4 Lambdas + failed workflows
    topic_id = next(k for k, v in template["Resources"].items() if v["Type"] == "AWS::SNS::Topic")
    for a in alarms:
        assert a["Properties"]["AlarmActions"] == [{"Ref": topic_id}]
        assert a["Properties"]["TreatMissingData"] == "notBreaching"
    assert len(_of_type(template, "AWS::CloudWatch::Dashboard")) == 1
    assert not _of_type(template, "AWS::SNS::Subscription"), "no email unless one is given at deploy time"

    with_email = _synth({"alarmEmail": "alerts@example.invalid"})
    subs = _of_type(with_email, "AWS::SNS::Subscription")
    assert len(subs) == 1 and subs[0]["Properties"]["Protocol"] == "email"


def test_xray_tracing_everywhere_and_still_no_reserved_concurrency() -> None:
    template = _synth()
    for f in _of_type(template, "AWS::Lambda::Function"):
        props = f["Properties"]
        if props.get("Handler", "").split(".")[0] in ("api_fn", "ws_router_fn", "shredder_fn"):
            assert props["TracingConfig"] == {"Mode": "Active"}, props["Handler"]
            assert "ReservedConcurrentExecutions" not in props
    sm = _of_type(template, "AWS::StepFunctions::StateMachine")[0]["Properties"]
    assert sm["TracingConfiguration"] == {"Enabled": True}


def test_amplify_hosted_portal_and_deploy_least_privilege() -> None:
    template = _synth()
    apps = _of_type(template, "AWS::Amplify::App")
    assert len(apps) == 1
    app = apps[0]
    assert app["DeletionPolicy"] == "Delete"
    assert "Repository" not in app["Properties"], "manual deployments, no Git token"
    assert "Strict-Transport-Security" in app["Properties"]["CustomHeaders"]
    branches = _of_type(template, "AWS::Amplify::Branch")
    assert len(branches) == 1 and branches[0]["Properties"]["BranchName"] == "main"
    assert branches[0]["Properties"]["EnableAutoBuild"] is False

    deployments = _of_type(template, "Custom::ShredPrintPortalDeployment")
    assert len(deployments) == 1
    props = deployments[0]["Properties"]
    for key in ("API_URL", "USER_POOL_ID", "CLIENT_ID", "REGION", "KIOSK_DOWNLOAD_URL", "AssetBucket", "AssetKey"):
        assert key in props
    assert props["KIOSK_DOWNLOAD_URL"] == ""
    assert any(k.startswith("WebPortalUrl") for k in template["Outputs"])

    fns = {f["Properties"].get("Handler"): f["Properties"] for f in _of_type(template, "AWS::Lambda::Function")}
    deploy_role = fns["portal_deploy_fn.handler.on_event"]["Role"]["Fn::GetAtt"][0]
    amplify_by_role: dict[str, set[str]] = {}
    for pol in _of_type(template, "AWS::IAM::Policy"):
        for st in pol["Properties"]["PolicyDocument"]["Statement"]:
            acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            for role in pol["Properties"].get("Roles", []):
                amplify_by_role.setdefault(role["Ref"], set()).update(a for a in acts if a.startswith("amplify:"))
    assert amplify_by_role[deploy_role] == {"amplify:CreateDeployment", "amplify:StartDeployment", "amplify:GetJob"}
    amplify_resources = json.dumps([
        st["Resource"]
        for pol in _of_type(template, "AWS::IAM::Policy")
        for st in pol["Properties"]["PolicyDocument"]["Statement"]
        if any(a.startswith("amplify:") for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]]))
    ])
    # The deploy failed live without deployments/*: Amplify checks CreateDeployment there.
    assert "/deployments/*" in amplify_resources and "/jobs/*" in amplify_resources
    others = {r: a for r, a in amplify_by_role.items() if r != deploy_role and a}
    assert not others, f"only the portal deploy function may touch Amplify: {others}"

    with_url = _synth({"kioskDownloadUrl": "https://example.com/kiosk.exe"})
    props = _of_type(with_url, "Custom::ShredPrintPortalDeployment")[0]["Properties"]
    assert props["KIOSK_DOWNLOAD_URL"] == "https://example.com/kiosk.exe"
    with pytest.raises(ValueError):
        _synth({"kioskDownloadUrl": "http://example.com/kiosk.exe"})


def test_shop_registration_routes_and_portal_map_key() -> None:
    template = _synth()
    routes = _route_keys(template)
    assert {"GET /v1/kiosks/me", "POST /v1/kiosks/me"} <= routes

    keys = _of_type(template, "AWS::Location::APIKey")
    assert len(keys) == 1
    props = keys[0]["Properties"]
    assert keys[0]["DeletionPolicy"] == "Delete"
    assert props["Restrictions"]["AllowActions"] == ["geo-maps:GetTile"], "tiles only"
    assert props["Restrictions"]["AllowResources"] == ["arn:aws:geo-maps:ap-south-1::provider/default"]
    referers = json.dumps(props["Restrictions"]["AllowReferers"])
    assert "localhost:8080" in referers and "DefaultDomain" in referers

    deploy = _of_type(template, "Custom::ShredPrintPortalDeployment")[0]["Properties"]
    assert "MapKeyName" in deploy and "MAP_API_KEY" not in deploy, "key value never in the template"
    assert deploy["MAP_STYLE_URL"].startswith("https://maps.geo.ap-south-1.amazonaws.com/v2/styles/")

    app = _of_type(template, "AWS::Amplify::App")[0]["Properties"]
    assert "value: strict-origin" in app["CustomHeaders"]


def test_cloudtrail_s3_data_events_for_ephemeral_only() -> None:
    template = _synth()
    trails = _of_type(template, "AWS::CloudTrail::Trail")
    assert len(trails) == 1
    props = trails[0]["Properties"]
    assert props["IsLogging"] is True
    assert props["EnableLogFileValidation"] is True
    assert props["IsMultiRegionTrail"] is False
    assert "CloudWatchLogsLogGroupArn" not in props
    (selector,) = props["EventSelectors"]
    assert selector["IncludeManagementEvents"] is False
    assert selector["ReadWriteType"] == "All"
    (resource,) = selector["DataResources"]
    assert resource["Type"] == "AWS::S3::Object"
    assert json.dumps(resource["Values"]).endswith('/ephemeral/"]]}]')

    buckets = [b for b in _of_type(template, "AWS::S3::Bucket")]
    assert all(b["DeletionPolicy"] == "Delete" for b in buckets)
