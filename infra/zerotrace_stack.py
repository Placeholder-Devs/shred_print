"""ZeroTrace AWS CDK v2 infrastructure stack targeting ap-south-1."""

from pathlib import Path

import aws_cdk as cdk
from aws_cdk import (
    aws_apigatewayv2 as apigwv2,
    aws_apigatewayv2_integrations as apigwv2_integrations,
    aws_dynamodb as dynamodb,
    aws_lambda as _lambda,
    aws_logs as logs,
    aws_s3 as s3,
)
from constructs import Construct


class ZeroTraceStack(cdk.Stack):
    """Core ZeroTrace serverless stack: S3, DynamoDB, Docker Lambdas, HTTP + WS APIs."""

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        allow_dev_auth = str(self.node.try_get_context("allow_dev_auth") or "true")
        backend_dir = str((Path(__file__).resolve().parent.parent / "backend").resolve())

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

        # ECR container-image Lambdas built from backend/Dockerfile.
        api_fn = _lambda.DockerImageFunction(
            self,
            "ApiFn",
            code=_lambda.DockerImageCode.from_image_asset(
                directory=backend_dir,
                cmd=["api_fn.handler.lambda_handler"],
            ),
            memory_size=512,
            timeout=cdk.Duration.seconds(15),
            log_group=api_log_group,
            environment={
                "TABLE_NAME": table.table_name,
                "BUCKET_NAME": bucket.bucket_name,
                "ALLOW_DEV_AUTH": allow_dev_auth,
                "PRESIGN_VAULT_TTL": "300",
                "PRESIGN_EPHEMERAL_PUT_TTL": "120",
                "PRESIGN_EPHEMERAL_GET_TTL": "60",
            },
        )

        ws_router_fn = _lambda.DockerImageFunction(
            self,
            "WsRouterFn",
            code=_lambda.DockerImageCode.from_image_asset(
                directory=backend_dir,
                cmd=["ws_router_fn.handler.lambda_handler"],
            ),
            memory_size=512,
            timeout=cdk.Duration.seconds(15),
            log_group=ws_log_group,
            environment={
                "TABLE_NAME": table.table_name,
                "ALLOW_DEV_AUTH": allow_dev_auth,
            },
        )

        # Least-privilege IAM grants.
        bucket.grant_read_write(api_fn)
        table.grant_read_write_data(api_fn)
        table.grant_read_write_data(ws_router_fn)

        # HTTP API Gateway v2 with stage throttling (rate=20, burst=40).
        http_api = apigwv2.HttpApi(
            self,
            "ZeroTraceHttpApi",
            create_default_stage=False,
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

        http_routes = [
            (apigwv2.HttpMethod.GET, "/health"),
            (apigwv2.HttpMethod.POST, "/v1/presign/vault"),
            (apigwv2.HttpMethod.POST, "/v1/presign/ephemeral"),
            (apigwv2.HttpMethod.POST, "/v1/sessions"),
            (apigwv2.HttpMethod.POST, "/v1/sessions/{session_id}/approve"),
            (apigwv2.HttpMethod.POST, "/v1/sessions/{session_id}/deny"),
            (apigwv2.HttpMethod.POST, "/v1/sessions/pickup"),
        ]
        for method, path in http_routes:
            http_api.add_routes(
                path=path,
                methods=[method],
                integration=api_integration,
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
        for action_route in ("pair", "approve", "key-relay", "wipe-attestation"):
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
