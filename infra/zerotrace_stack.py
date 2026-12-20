"""ZeroTrace AWS CDK v2 infrastructure stack targeting ap-south-1."""

import os
from pathlib import Path

import aws_cdk as cdk
from aws_cdk import (
    aws_amplify as amplify,
    aws_apigatewayv2 as apigwv2,
    aws_apigatewayv2_authorizers as apigwv2_authorizers,
    aws_apigatewayv2_integrations as apigwv2_integrations,
    aws_cloudtrail as cloudtrail,
    aws_cloudwatch as cloudwatch,
    aws_cloudwatch_actions as cw_actions,
    aws_dynamodb as dynamodb,
    aws_events as events,
    aws_events_targets as events_targets,
    aws_iam as iam,
    aws_kms as kms,
    aws_lambda as _lambda,
    aws_lambda_event_sources as lambda_event_sources,
    aws_location as location,
    aws_logs as logs,
    aws_s3 as s3,
    aws_s3_assets as s3_assets,
    aws_sns as sns,
    aws_sns_subscriptions as sns_subs,
    aws_sqs as sqs,
    aws_stepfunctions as sfn,
    aws_stepfunctions_tasks as sfn_tasks,
    custom_resources as cr,
)
from constructs import Construct

from infra.constructs.auth_avp import AuthAvpConstruct

# Files under backend/ that must never ship inside the Lambda zip.
_LAMBDA_ASSET_EXCLUDES = [
    "**/tests",
    "**/__pycache__",
    "**/*.pyc",
    ".pytest_cache",
]

# web-portal/ files that are not part of the hosted site. config.js is left out
# because the deploy step writes a hosted one from live stack values.
_PORTAL_ASSET_EXCLUDES = ["config.js", "tests", "README.md", ".gitkeep", "**/.DS_Store"]
# Security headers Amplify adds to every response (each page also has its own CSP and
# referrer meta tag). strict-origin sends only the site's origin, never a path: the map
# tile requests (made from a web worker, which follows this header) need it so the
# Amazon Location key's referrer restriction can match.
_PORTAL_CUSTOM_HEADERS = """customHeaders:
  - pattern: '**'
    headers:
      - key: Strict-Transport-Security
        value: max-age=31536000; includeSubDomains
      - key: X-Content-Type-Options
        value: nosniff
      - key: X-Frame-Options
        value: DENY
      - key: Referrer-Policy
        value: strict-origin
"""
_PORTAL_BRANCH = "main"


class ZeroTraceStack(cdk.Stack):
    """Core ZeroTrace serverless stack: S3, DynamoDB, zipped Python Lambdas, HTTP + WS APIs.

    CDK context flags (``-c key=value``):
      - ``allow_dev_auth`` (default ``true``): accept ``X-ZeroTrace-Dev-Auth``. When
        ``false``, every HTTP route except ``/health`` requires a Cognito JWT.
      - ``printTtlSec`` (default ``60``): default print-session TTL in seconds.
      - ``enableCloudVault`` (default ``false``): [OPTIONAL] encrypted S3 ``vault/``
        backup. Off by default (Phone-Only Vault).
      - ``portalOrigins`` (default ``http://localhost:8080``): comma-separated browser
        origins allowed by CORS on the HTTP API, on top of the hosted portal's own
        Amplify URL (always allowed).
      - ``kioskDownloadUrl`` (default empty): ``https://`` link the hosted portal's
        kiosk page offers as the download. Empty = "Download coming soon".
      - ``alarmEmail`` (or env ``SHREDPRINT_ALARM_EMAIL``): email subscribed to the
        alerts topic. Never commit an address; unset = topic without subscribers.

    No reserved or provisioned concurrency is set anywhere: fresh AWS accounts cap
    regional Lambda concurrency at 10 and such settings fail the deploy.
    """

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        allow_dev_auth = str(self.node.try_get_context("allow_dev_auth") or "true").lower()
        print_ttl_sec = str(int(self.node.try_get_context("printTtlSec") or 60))
        enable_cloud_vault = str(
            self.node.try_get_context("enableCloudVault") or "false"
        ).lower()
        portal_origins = [
            o.strip()
            for o in str(
                self.node.try_get_context("portalOrigins") or "http://localhost:8080"
            ).split(",")
            if o.strip()
        ]
        kiosk_download_url = str(self.node.try_get_context("kioskDownloadUrl") or "").strip()
        if kiosk_download_url and not kiosk_download_url.startswith("https://"):
            raise ValueError("kioskDownloadUrl must be an https:// link")
        alarm_email = str(
            self.node.try_get_context("alarmEmail") or os.environ.get("SHREDPRINT_ALARM_EMAIL", "")
        ).strip()
        metrics_namespace = f"ShredPrint/{self.stack_name}"
        backend_dir = str((Path(__file__).resolve().parent.parent / "backend").resolve())

        # Cognito User Pool + Verified Permissions (Cedar). Construct ID unchanged
        # ("AuthAvp") so logical IDs match the Day-1 stack.
        auth = AuthAvpConstruct(self, "AuthAvp")

        # S3 bucket for encrypted vault/ and single-use ephemeral/ envelopes.
        # Zero hardcoded physical names; RemovalPolicy.DESTROY for clean teardown.
        bucket = s3.Bucket(
            self,
            "ZeroTraceBucket",
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            removal_policy=cdk.RemovalPolicy.DESTROY,
            auto_delete_objects=True,
            cors=[
                s3.CorsRule(
                    allowed_methods=[
                        s3.HttpMethods.PUT,
                        s3.HttpMethods.GET,
                        s3.HttpMethods.HEAD,
                    ],
                    allowed_origins=["*"],
                    allowed_headers=["*"],
                    exposed_headers=["ETag"],
                    max_age=3000,
                )
            ],
            lifecycle_rules=[
                s3.LifecycleRule(
                    id="VaultAbortIncompleteMultipart",
                    prefix="vault/",
                    abort_incomplete_multipart_upload_after=cdk.Duration.days(1),
                    enabled=True,
                ),
                s3.LifecycleRule(
                    id="EphemeralOneDayExpiration",
                    prefix="ephemeral/",
                    expiration=cdk.Duration.days(1),
                    abort_incomplete_multipart_upload_after=cdk.Duration.days(1),
                    enabled=True,
                ),
            ],
        )

        self._add_audit_trail(bucket)

        # DynamoDB single-table schema (pk, sk, GSI1PK, GSI1SK, ttl).
        table = dynamodb.Table(
            self,
            "ZeroTraceTable",
            partition_key=dynamodb.Attribute(
                name="pk", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(
                name="sk", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            time_to_live_attribute="ttl",
            removal_policy=cdk.RemovalPolicy.DESTROY,
            # Change feed for the shredder: session created -> start the shred
            # workflow; status DENIED/WIPED -> wake it up (ShredTriggerFn).
            stream=dynamodb.StreamViewType.NEW_AND_OLD_IMAGES,
        )
        table.add_global_secondary_index(
            index_name="GSI1",
            partition_key=dynamodb.Attribute(
                name="GSI1PK", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(
                name="GSI1SK", type=dynamodb.AttributeType.STRING
            ),
            projection_type=dynamodb.ProjectionType.ALL,
        )

        # Asymmetric KMS key that signs the split Certificate of Destruction
        # (docs/TECHNICAL_REFERENCE.md §7). Only ShredderFn may sign; ApiFn may only read the public key.
        receipt_key = kms.Key(
            self,
            "ReceiptSigningKey",
            description="Shred Print: signs split destruction receipts (ECDSA_SHA_256)",
            key_spec=kms.KeySpec.ECC_NIST_P256,
            key_usage=kms.KeyUsage.SIGN_VERIFY,
            pending_window=cdk.Duration.days(7),
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )

        # Amazon Location Service: one 200 m circular geofence per registered kiosk
        # (ID = kiosk sub), seeded by scripts/register_kiosk_location.py. ApiFn only
        # reads it. The collection needs a name: derived from the stack name.
        geofences = location.CfnGeofenceCollection(
            self,
            "KioskGeofences",
            collection_name=f"{self.stack_name}-kiosks",
            description="Shred Print kiosk locations (200 m geofence per kiosk)",
        )
        geofences.apply_removal_policy(cdk.RemovalPolicy.DESTROY)

        # CloudWatch LogGroups with 1-week retention and DESTROY policy.
        api_log_group = logs.LogGroup(
            self,
            "ApiFnLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        ws_log_group = logs.LogGroup(
            self,
            "WsRouterFnLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )

        # Zipped Python Lambdas (no ECR): boto3 ships with the python3.12 runtime, so
        # backend/ is zipped as-is and `cdk deploy --hotswap-fallback` updates code
        # in seconds.
        lambda_code = _lambda.Code.from_asset(backend_dir, exclude=_LAMBDA_ASSET_EXCLUDES)

        api_fn = _lambda.Function(
            self,
            "ApiFn",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="api_fn.handler.lambda_handler",
            code=lambda_code,
            memory_size=512,
            timeout=cdk.Duration.seconds(15),
            log_group=api_log_group,
            tracing=_lambda.Tracing.ACTIVE,
            environment={
                "TABLE_NAME": table.table_name,
                "BUCKET_NAME": bucket.bucket_name,
                "ALLOW_DEV_AUTH": allow_dev_auth,
                "PRESIGN_VAULT_TTL": "300",
                "PRESIGN_EPHEMERAL_PUT_TTL": "120",
                "PRESIGN_EPHEMERAL_GET_TTL": "60",
                "DEFAULT_PRINT_TTL_SEC": print_ttl_sec,
                "ENABLE_CLOUD_VAULT": enable_cloud_vault,
                "POLICY_STORE_ID": auth.policy_store_id,
                "RECEIPT_KEY_ID": receipt_key.key_arn,
                "GEOFENCE_COLLECTION": geofences.collection_name,
                "METRICS_NAMESPACE": metrics_namespace,
            },
        )

        ws_router_fn = _lambda.Function(
            self,
            "WsRouterFn",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="ws_router_fn.handler.lambda_handler",
            code=lambda_code,
            memory_size=512,
            timeout=cdk.Duration.seconds(15),
            log_group=ws_log_group,
            tracing=_lambda.Tracing.ACTIVE,
            environment={
                "TABLE_NAME": table.table_name,
                "ALLOW_DEV_AUTH": allow_dev_auth,
                # $connect verifies Cognito access tokens against this pool/client.
                "USER_POOL_ID": auth.user_pool.user_pool_id,
                "USER_POOL_CLIENT_ID": auth.user_pool_client.user_pool_client_id,
            },
        )

        # Least-privilege IAM grants.
        bucket.grant_read_write(api_fn)
        table.grant_read_write_data(api_fn)
        table.grant_read_write_data(ws_router_fn)
        # Ready for Day-2 Cedar wiring in the pickup path.
        auth.grant_is_authorized(api_fn)
        receipt_key.grant(api_fn, "kms:GetPublicKey")
        # GetGeofence: location check. PutGeofence: a shop registers its own kiosk
        # (POST /v1/kiosks/me, geofence ID = the caller's token sub).
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                actions=["geo:GetGeofence", "geo:PutGeofence"], resources=[geofences.attr_arn]
            )
        )

        shredder = self._add_shredder(table, bucket, lambda_code, receipt_key, metrics_namespace)

        # Amplify Hosting for web-portal/ (manual deployments, no Git connection).
        portal_app = amplify.CfnApp(
            self,
            "WebPortalApp",
            name=f"{self.stack_name}-portal",
            description="Shred Print web portal (deletion audit, kiosk download)",
            platform="WEB",
            custom_headers=_PORTAL_CUSTOM_HEADERS,
        )
        portal_app.apply_removal_policy(cdk.RemovalPolicy.DESTROY)
        portal_branch = amplify.CfnBranch(
            self,
            "WebPortalBranch",
            app_id=portal_app.attr_app_id,
            branch_name=_PORTAL_BRANCH,
            stage="PRODUCTION",
            enable_auto_build=False,
        )
        portal_branch.apply_removal_policy(cdk.RemovalPolicy.DESTROY)
        portal_url = f"https://{_PORTAL_BRANCH}.{portal_app.attr_default_domain}"

        # Amazon Location API key for the portal's shop map: map tiles only (style and
        # fonts need no key), and only from the hosted portal or local dev. The key
        # value never enters the template: the portal deploy step reads it.
        map_key = location.CfnAPIKey(
            self,
            "PortalMapKey",
            key_name=f"{self.stack_name}-portal-map",
            description="Shred Print portal shop map (tiles only)",
            no_expiry=True,
            force_delete=True,
            force_update=True,
            restrictions=location.CfnAPIKey.ApiKeyRestrictionsProperty(
                allow_actions=["geo-maps:GetTile"],
                allow_resources=[f"arn:aws:geo-maps:{self.region}::provider/default"],
                allow_referers=[f"{portal_url}/*", "http://localhost:8080/*"],
            ),
        )
        map_key.apply_removal_policy(cdk.RemovalPolicy.DESTROY)

        # HTTP API Gateway v2 with stage throttling (rate=20, burst=40).
        http_api = apigwv2.HttpApi(
            self,
            "ZeroTraceHttpApi",
            create_default_stage=False,
            # Lets the web portal call the API from a browser. API Gateway answers
            # the OPTIONS preflight itself, before the JWT authorizer runs.
            cors_preflight=apigwv2.CorsPreflightOptions(
                allow_origins=portal_origins + [portal_url],
                allow_methods=[
                    apigwv2.CorsHttpMethod.GET,
                    apigwv2.CorsHttpMethod.POST,
                    apigwv2.CorsHttpMethod.OPTIONS,
                ],
                allow_headers=["Authorization", "Content-Type"],
                max_age=cdk.Duration.hours(1),
            ),
        )
        http_stage = apigwv2.HttpStage(
            self,
            "ZeroTraceHttpStage",
            http_api=http_api,
            stage_name="$default",
            auto_deploy=True,
            throttle=apigwv2.ThrottleSettings(
                rate_limit=20,
                burst_limit=40,
            ),
        )

        api_integration = apigwv2_integrations.HttpLambdaIntegration(
            "ApiLambdaIntegration", api_fn
        )

        # With dev auth off, API Gateway validates the Cognito JWT and passes its
        # claims to ApiFn (requestContext.authorizer.jwt.claims).
        jwt_authorizer = None
        if allow_dev_auth != "true":
            jwt_authorizer = apigwv2_authorizers.HttpUserPoolAuthorizer(
                "CognitoJwtAuthorizer",
                auth.user_pool,
                user_pool_clients=[auth.user_pool_client],
            )

        http_routes = [
            (apigwv2.HttpMethod.GET, "/health"),
            (apigwv2.HttpMethod.POST, "/v1/presign/vault"),
            (apigwv2.HttpMethod.POST, "/v1/presign/ephemeral"),
            (apigwv2.HttpMethod.POST, "/v1/sessions"),
            (apigwv2.HttpMethod.POST, "/v1/sessions/{session_id}/approve"),
            (apigwv2.HttpMethod.POST, "/v1/sessions/{session_id}/deny"),
            (apigwv2.HttpMethod.POST, "/v1/sessions/pickup"),
            (apigwv2.HttpMethod.GET, "/v1/sessions/{session_id}/receipt"),
            (apigwv2.HttpMethod.GET, "/v1/receipts/public-key"),
            (apigwv2.HttpMethod.POST, "/v1/sessions/{session_id}/location"),
            # Phone fetches the paired shop's public circle and checks distance on-device
            # (its GPS never leaves the phone). Owner-only; checked in ApiFn.
            (apigwv2.HttpMethod.GET, "/v1/sessions/{session_id}/geofence"),
            (apigwv2.HttpMethod.GET, "/v1/kiosks/me"),
            (apigwv2.HttpMethod.POST, "/v1/kiosks/me"),
        ]
        if enable_cloud_vault != "true":
            http_routes.remove((apigwv2.HttpMethod.POST, "/v1/presign/vault"))
        for method, path in http_routes:
            http_api.add_routes(
                path=path,
                methods=[method],
                integration=api_integration,
                authorizer=None if path == "/health" else jwt_authorizer,
            )

        # WebSocket API Gateway v2 with stage throttling (rate=20, burst=40).
        ws_api = apigwv2.WebSocketApi(
            self,
            "ZeroTraceWsApi",
            route_selection_expression="$request.body.action",
            connect_route_options=apigwv2.WebSocketRouteOptions(
                integration=apigwv2_integrations.WebSocketLambdaIntegration(
                    "WsConnectIntegration", ws_router_fn
                )
            ),
            disconnect_route_options=apigwv2.WebSocketRouteOptions(
                integration=apigwv2_integrations.WebSocketLambdaIntegration(
                    "WsDisconnectIntegration", ws_router_fn
                )
            ),
            default_route_options=apigwv2.WebSocketRouteOptions(
                integration=apigwv2_integrations.WebSocketLambdaIntegration(
                    "WsDefaultIntegration", ws_router_fn
                )
            ),
        )
        for action_route in (
            "pair",
            "kiosk-pubkey",
            "approve",
            "key-relay",
            "wipe-attestation",
        ):
            ws_api.add_route(
                action_route,
                integration=apigwv2_integrations.WebSocketLambdaIntegration(
                    f"WsRoute{action_route.title().replace('-', '')}",
                    ws_router_fn,
                ),
            )

        ws_stage = apigwv2.WebSocketStage(
            self,
            "ZeroTraceWsStage",
            web_socket_api=ws_api,
            stage_name="prod",
            auto_deploy=True,
            throttle=apigwv2.ThrottleSettings(
                rate_limit=20,
                burst_limit=40,
            ),
        )
        ws_api.grant_manage_connections(ws_router_fn)

        # Stack outputs (no hardcoded resource names).
        cdk.CfnOutput(self, "HttpApiUrl", value=http_stage.url)
        cdk.CfnOutput(self, "WsApiUrl", value=ws_stage.url)
        cdk.CfnOutput(self, "BucketName", value=bucket.bucket_name)
        cdk.CfnOutput(self, "TableName", value=table.table_name)
        cdk.CfnOutput(self, "ReceiptKeyArn", value=receipt_key.key_arn)
        cdk.CfnOutput(self, "GeofenceCollectionName", value=geofences.collection_name)

        self._add_portal_deployment(
            portal_app=portal_app,
            portal_branch=portal_branch,
            map_key=map_key,
            lambda_code=lambda_code,
            config={
                "API_URL": http_api.api_endpoint,
                "USER_POOL_ID": auth.user_pool.user_pool_id,
                "CLIENT_ID": auth.user_pool_client.user_pool_client_id,
                "REGION": self.region,
                "KIOSK_DOWNLOAD_URL": kiosk_download_url,
                "MAP_STYLE_URL": f"https://maps.geo.{self.region}.amazonaws.com/v2/styles/Standard/descriptor",
            },
        )
        cdk.CfnOutput(self, "WebPortalUrl", value=portal_url)

        self._add_monitoring(
            functions={
                "ApiFn": api_fn,
                "WsRouterFn": ws_router_fn,
                "ShredderFn": shredder["shredder_fn"],
                "ShredTriggerFn": shredder["trigger_fn"],
            },
            state_machine=shredder["state_machine"],
            queues=shredder["queues"],
            metrics_namespace=metrics_namespace,
            alarm_email=alarm_email,
        )

    def _add_audit_trail(self, bucket: s3.Bucket) -> None:
        """CloudTrail S3 data events for ephemeral/: an independent AWS log of every
        upload, download and delete of the encrypted envelopes, for later audit.

        Not for the live demo (CloudTrail delivers 5-15 minutes late): live proof is
        S3 NoSuchKey, the Step Functions graph, the KMS receipt and CloudWatch.
        Data events only, no management events; log file integrity validation on.
        """
        trail_bucket = s3.Bucket(
            self,
            "AuditTrailBucket",
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            removal_policy=cdk.RemovalPolicy.DESTROY,
            auto_delete_objects=True,
            lifecycle_rules=[s3.LifecycleRule(id="ExpireAuditLogs", expiration=cdk.Duration.days(30))],
        )
        trail = cloudtrail.Trail(
            self,
            "EphemeralDataEventsTrail",
            bucket=trail_bucket,
            is_multi_region_trail=False,
            include_global_service_events=False,
            management_events=cloudtrail.ReadWriteType.NONE,
            enable_file_validation=True,
            send_to_cloud_watch_logs=False,
        )
        trail.add_s3_event_selector(
            [cloudtrail.S3EventSelector(bucket=bucket, object_prefix="ephemeral/")],
            read_write_type=cloudtrail.ReadWriteType.ALL,
            include_management_events=False,
        )
        cdk.CfnOutput(self, "AuditTrailBucketName", value=trail_bucket.bucket_name)

    def _add_portal_deployment(
        self,
        *,
        portal_app: amplify.CfnApp,
        portal_branch: amplify.CfnBranch,
        map_key: location.CfnAPIKey,
        lambda_code: _lambda.Code,
        config: dict,
    ) -> None:
        """Publish web-portal/ to the Amplify branch on every deploy that changes it.

        A custom resource zips the site (CDK asset), adds a hosted config.js with
        live values (USE_FAKE_DATA false) and waits until Amplify reports it live.
        """
        portal_dir = str((Path(__file__).resolve().parent.parent / "web-portal").resolve())
        site = s3_assets.Asset(self, "WebPortalSite", path=portal_dir, exclude=_PORTAL_ASSET_EXCLUDES)

        deploy_log_group = logs.LogGroup(
            self,
            "PortalDeployFnLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        deploy_fn = _lambda.Function(
            self,
            "PortalDeployFn",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="portal_deploy_fn.handler.on_event",
            code=lambda_code,
            memory_size=256,
            timeout=cdk.Duration.minutes(5),
            log_group=deploy_log_group,
            tracing=_lambda.Tracing.ACTIVE,
        )
        site.grant_read(deploy_fn)
        deploy_fn.add_to_role_policy(
            iam.PolicyStatement(
                actions=["amplify:CreateDeployment", "amplify:StartDeployment", "amplify:GetJob"],
                # Amplify checks CreateDeployment against .../deployments/*, GetJob against .../jobs/*.
                resources=[
                    portal_branch.attr_arn,
                    f"{portal_branch.attr_arn}/deployments/*",
                    f"{portal_branch.attr_arn}/jobs/*",
                ],
            )
        )

        # Reads the map key's value at deploy time, for the hosted config.js only.
        deploy_fn.add_to_role_policy(
            iam.PolicyStatement(actions=["geo:DescribeKey"], resources=[map_key.attr_arn])
        )

        provider_log_group = logs.LogGroup(
            self,
            "PortalDeployProviderLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        provider = cr.Provider(
            self,
            "PortalDeployProvider",
            on_event_handler=deploy_fn,
            log_group=provider_log_group,
        )
        deployment = cdk.CustomResource(
            self,
            "WebPortalDeployment",
            service_token=provider.service_token,
            resource_type="Custom::ShredPrintPortalDeployment",
            properties={
                "AppId": portal_app.attr_app_id,
                "BranchName": portal_branch.branch_name,
                "AssetBucket": site.s3_bucket_name,
                "AssetKey": site.s3_object_key,
                "MapKeyName": map_key.key_name,
                **config,
            },
        )
        deployment.node.add_dependency(portal_branch)
        deployment.node.add_dependency(map_key)

    def _add_shredder(
        self,
        table: dynamodb.Table,
        bucket: s3.Bucket,
        lambda_code: _lambda.Code,
        receipt_key: kms.Key,
        metrics_namespace: str,
    ) -> dict:
        """Step Functions shredder: delete ephemeral/<session_id>/ on print, deny or timeout.

        One Standard workflow execution per session (name = session_id):

            RegisterShredToken (ShredderFn, .waitForTaskToken, timeout = $.wait_seconds)
              |- signal {"outcome": PRINTED|DENIED}  -> ReasonFromSignal -> Shred
              |- States.Timeout                      -> ReasonTimeout    -> Shred
              |- any other error -> WaitOutTtl (wait $.wait_seconds) -> ReasonTimeout -> Shred
            Shred (ShredderFn, idempotent, retried) -> Shredded

        ShredTriggerFn reads the table's stream: it starts the execution when a
        session is created and sends the signal when the status becomes DENIED
        (owner tapped Deny) or WIPED (kiosk wipe attestation). ApiFn and
        WsRouterFn are unchanged.
        """
        shredder_log_group = logs.LogGroup(
            self,
            "ShredderFnLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        shredder_fn = _lambda.Function(
            self,
            "ShredderFn",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="shredder_fn.handler.lambda_handler",
            code=lambda_code,
            memory_size=256,
            # 60 s: the hourly sweep may list and delete many prefixes.
            timeout=cdk.Duration.seconds(60),
            log_group=shredder_log_group,
            tracing=_lambda.Tracing.ACTIVE,
            environment={
                "TABLE_NAME": table.table_name,
                "BUCKET_NAME": bucket.bucket_name,
                "RECEIPT_KEY_ID": receipt_key.key_arn,
                "METRICS_NAMESPACE": metrics_namespace,
            },
        )
        # Signs the receipt after each shred (sign only: no decrypt, no admin).
        receipt_key.grant(shredder_fn, "kms:Sign")
        # Only the ephemeral/ lane: list + delete, never the optional vault/.
        bucket.grant_read(shredder_fn, "ephemeral/*")
        bucket.grant_delete(shredder_fn, "ephemeral/*")
        table.grant_read_write_data(shredder_fn)

        register = sfn_tasks.LambdaInvoke(
            self,
            "RegisterShredToken",
            lambda_function=shredder_fn,
            integration_pattern=sfn.IntegrationPattern.WAIT_FOR_TASK_TOKEN,
            payload=sfn.TaskInput.from_object(
                {
                    "action": "register_token",
                    "session_id": sfn.JsonPath.string_at("$.session_id"),
                    "task_token": sfn.JsonPath.task_token,
                }
            ),
            task_timeout=sfn.Timeout.at("$.wait_seconds"),
            result_path="$.signal",
        )
        reason_from_signal = sfn.Pass(
            self,
            "ReasonFromSignal",
            parameters={
                "session_id.$": "$.session_id",
                "reason.$": "$.signal.outcome",
            },
        )
        reason_timeout = sfn.Pass(
            self,
            "ReasonTimeout",
            parameters={"session_id.$": "$.session_id", "reason": "TIMEOUT"},
        )
        wait_out_ttl = sfn.Wait(
            self,
            "WaitOutTtl",
            time=sfn.WaitTime.seconds_path("$.wait_seconds"),
        )
        shred = sfn_tasks.LambdaInvoke(
            self,
            "Shred",
            lambda_function=shredder_fn,
            payload=sfn.TaskInput.from_object(
                {
                    "action": "shred",
                    "session_id": sfn.JsonPath.string_at("$.session_id"),
                    "reason": sfn.JsonPath.string_at("$.reason"),
                }
            ),
            payload_response_only=True,
        )
        shred.add_retry(
            errors=["States.ALL"],
            max_attempts=4,
            interval=cdk.Duration.seconds(2),
            backoff_rate=2,
        )

        register.add_catch(reason_timeout, errors=["States.Timeout"], result_path="$.error")
        register.add_catch(wait_out_ttl, errors=["States.ALL"], result_path="$.error")
        register.next(reason_from_signal)
        reason_from_signal.next(shred)
        wait_out_ttl.next(reason_timeout)
        reason_timeout.next(shred)
        shred.next(sfn.Succeed(self, "Shredded"))

        state_machine = sfn.StateMachine(
            self,
            "ShredWorkflow",
            definition_body=sfn.DefinitionBody.from_chainable(register),
            state_machine_type=sfn.StateMachineType.STANDARD,
            # Longest session TTL is 3600 s (+ grace); nothing should run longer.
            timeout=cdk.Duration.hours(2),
            removal_policy=cdk.RemovalPolicy.DESTROY,
            tracing_enabled=True,
        )

        trigger_log_group = logs.LogGroup(
            self,
            "ShredTriggerFnLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )
        # Separate function from ShredderFn: the workflow invokes ShredderFn, and
        # this one starts/signals the workflow (one function doing both would be
        # an IAM dependency cycle).
        trigger_fn = _lambda.Function(
            self,
            "ShredTriggerFn",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="shredder_fn.trigger.lambda_handler",
            code=lambda_code,
            memory_size=256,
            timeout=cdk.Duration.seconds(30),
            log_group=trigger_log_group,
            tracing=_lambda.Tracing.ACTIVE,
            environment={
                "STATE_MACHINE_ARN": state_machine.state_machine_arn,
                "SHRED_GRACE_SEC": "15",
            },
        )
        state_machine.grant_start_execution(trigger_fn)
        state_machine.grant_task_response(trigger_fn)

        # Dead-letter queues: nothing that failed to shred disappears silently.
        def _dlq(construct_id: str) -> sqs.Queue:
            return sqs.Queue(
                self,
                construct_id,
                retention_period=cdk.Duration.days(14),
                encryption=sqs.QueueEncryption.SQS_MANAGED,
                enforce_ssl=True,
                removal_policy=cdk.RemovalPolicy.DESTROY,
            )

        trigger_dlq = _dlq("ShredTriggerDlq")  # stream records ShredTriggerFn gave up on
        failed_shreds = _dlq("ShredFailuresQueue")  # workflows that FAILED / TIMED_OUT / ABORTED
        sweep_dlq = _dlq("OrphanSweepDlq")  # sweep invocations EventBridge could not deliver

        events.Rule(
            self,
            "ShredWorkflowFailedRule",
            description="Shred workflow ended without shredding: keep a record in SQS",
            event_pattern=events.EventPattern(
                source=["aws.states"],
                detail_type=["Step Functions Execution Status Change"],
                detail={
                    "status": ["FAILED", "TIMED_OUT", "ABORTED"],
                    "stateMachineArn": [state_machine.state_machine_arn],
                },
            ),
            targets=[events_targets.SqsQueue(failed_shreds)],
        )

        # Hourly safety net: shred ephemeral/ objects whose own workflow never ran.
        events.Rule(
            self,
            "OrphanSweepSchedule",
            description="Hourly sweep of leftover ephemeral/ objects",
            schedule=events.Schedule.rate(cdk.Duration.hours(1)),
            targets=[
                events_targets.LambdaFunction(
                    shredder_fn,
                    event=events.RuleTargetInput.from_object({"action": "sweep"}),
                    retry_attempts=0,
                    dead_letter_queue=sweep_dlq,
                )
            ],
        )

        trigger_fn.add_event_source(
            lambda_event_sources.DynamoEventSource(
                table,
                starting_position=_lambda.StartingPosition.LATEST,
                batch_size=25,
                retry_attempts=5,
                bisect_batch_on_error=True,
                report_batch_item_failures=True,
                on_failure=lambda_event_sources.SqsDlq(trigger_dlq),
                filters=[
                    _lambda.FilterCriteria.filter(
                        {
                            "dynamodb": {
                                "Keys": {
                                    "pk": {"S": _lambda.FilterRule.begins_with("SESSION#")},
                                    "sk": {"S": _lambda.FilterRule.is_equal("META")},
                                }
                            }
                        }
                    )
                ],
            )
        )

        cdk.CfnOutput(self, "ShredWorkflowArn", value=state_machine.state_machine_arn)
        return {
            "shredder_fn": shredder_fn,
            "trigger_fn": trigger_fn,
            "state_machine": state_machine,
            "queues": {
                "ShredTriggerDlq": trigger_dlq,
                "ShredFailuresQueue": failed_shreds,
                "OrphanSweepDlq": sweep_dlq,
            },
        }

    def _add_monitoring(
        self,
        *,
        functions: dict,
        state_machine: sfn.StateMachine,
        queues: dict,
        metrics_namespace: str,
        alarm_email: str,
    ) -> None:
        """SNS alerts topic, alarms and one CloudWatch dashboard.

        Alarms: any message in a dead-letter queue, any Lambda error, any failed
        shred workflow. Custom metrics come from the Lambdas' EMF log lines
        (backend/shredprint_metrics.py): Shredded{Reason}, ShredLatency,
        CedarDenied{Reason}, OrphansSwept.
        """
        topic = sns.Topic(self, "AlertsTopic", display_name="Shred Print alerts")
        topic.apply_removal_policy(cdk.RemovalPolicy.DESTROY)
        if alarm_email:
            topic.add_subscription(sns_subs.EmailSubscription(alarm_email))
        notify = cw_actions.SnsAction(topic)
        five_min = cdk.Duration.minutes(5)

        def _alarm(construct_id: str, metric: cloudwatch.IMetric, description: str) -> None:
            alarm = cloudwatch.Alarm(
                self,
                construct_id,
                metric=metric,
                threshold=1,
                evaluation_periods=1,
                comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
                treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
                alarm_description=description,
            )
            alarm.add_alarm_action(notify)

        for name, queue in queues.items():
            _alarm(
                f"{name}Alarm",
                queue.metric_approximate_number_of_messages_visible(period=five_min, statistic="Maximum"),
                f"{name} has messages: something was not shredded or swept",
            )
        for name, fn in functions.items():
            _alarm(f"{name}ErrorsAlarm", fn.metric_errors(period=five_min, statistic="Sum"), f"{name} errors")
        _alarm(
            "ShredWorkflowFailedAlarm",
            state_machine.metric_failed(period=five_min, statistic="Sum"),
            "A shred workflow failed",
        )

        def _custom(name: str, reason: str | None = None, statistic: str = "Sum", label: str | None = None):
            return cloudwatch.Metric(
                namespace=metrics_namespace,
                metric_name=name,
                dimensions_map={"Reason": reason} if reason else None,
                statistic=statistic,
                period=five_min,
                label=label or (f"{name} {reason}" if reason else name),
            )

        dashboard = cloudwatch.Dashboard(self, "ShredPrintDashboard")
        dashboard.add_widgets(
            cloudwatch.GraphWidget(
                title="Sessions shredded (by reason)",
                left=[
                    _custom("Shredded", "PRINTED", label="Printed (wipe attested)"),
                    _custom("Shredded", "DENIED", label="Denied"),
                    _custom("Shredded", "TIMEOUT", label="Expired unused"),
                ],
                width=12,
            ),
            cloudwatch.GraphWidget(
                title="Wipe attested -> S3 copy gone (seconds)",
                left=[
                    _custom("ShredLatency", statistic="Average", label="Average"),
                    _custom("ShredLatency", statistic="Maximum", label="Max"),
                ],
                width=12,
            ),
        )
        dashboard.add_widgets(
            cloudwatch.GraphWidget(
                title="Cedar denied pickups",
                left=[
                    _custom("CedarDenied", "policy_deny", label="Policy deny"),
                    _custom("CedarDenied", "policy_unavailable", label="AVP unavailable (fail closed)"),
                ],
                width=8,
            ),
            cloudwatch.GraphWidget(
                title="Shred workflows",
                left=[
                    state_machine.metric_started(period=five_min, statistic="Sum", label="Started"),
                    state_machine.metric_succeeded(period=five_min, statistic="Sum", label="Succeeded"),
                    state_machine.metric_failed(period=five_min, statistic="Sum", label="Failed"),
                ],
                width=8,
            ),
            cloudwatch.GraphWidget(
                title="Lambda errors",
                left=[fn.metric_errors(period=five_min, statistic="Sum", label=n) for n, fn in functions.items()],
                width=8,
            ),
        )
        dashboard.add_widgets(
            cloudwatch.GraphWidget(
                title="Dead-letter queues (should stay 0)",
                left=[
                    q.metric_approximate_number_of_messages_visible(period=five_min, statistic="Maximum", label=n)
                    for n, q in queues.items()
                ],
                width=12,
            ),
            cloudwatch.GraphWidget(
                title="Orphans swept (hourly safety net)",
                left=[_custom("OrphansSwept", label="Orphan prefixes swept")],
                width=12,
            ),
        )
        cdk.CfnOutput(self, "AlertsTopicArn", value=topic.topic_arn)
        cdk.CfnOutput(
            self,
            "DashboardUrl",
            value=f"https://{self.region}.console.aws.amazon.com/cloudwatch/home?region={self.region}#dashboards:name={dashboard.dashboard_name}",
        )
