"""Composable CDK v2 construct for Cognito User Pool and Amazon Verified Permissions (Cedar)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import aws_cdk as cdk
from aws_cdk import (
    aws_cognito as cognito,
    aws_iam as iam,
    aws_verifiedpermissions as avp,
)
from constructs import Construct

_DEFAULT_POLICIES_DIR = Path(__file__).resolve().parents[2] / "policies"
_DEFAULT_POLICY_PATH = _DEFAULT_POLICIES_DIR / "pickup_policy.cedar"
_DEFAULT_SCHEMA_PATH = _DEFAULT_POLICIES_DIR / "schema.cedarschema.json"


class AuthAvpConstruct(Construct):
    """Cognito User Pool + Amazon Verified Permissions (AVP) PolicyStore & Cedar policy.

    Note on CloudFormation / CDK L1 mapping:
    `AWS::VerifiedPermissions::PolicyStore` embeds the Cedar JSON schema via
    `CfnPolicyStore.SchemaDefinitionProperty(cedar_json=...)` (CDK v2 does not
    expose a separate `CfnSchema` resource), paired with `CfnPolicy` for the
    Cedar `PickupPrintJob` policy statement.
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        policy_path: Optional[Path | str] = None,
        schema_path: Optional[Path | str] = None,
        create_outputs: bool = True,
        attach_identity_source: bool = True,
    ) -> None:
        super().__init__(scope, construct_id)

        resolved_policy_path = Path(policy_path) if policy_path else _DEFAULT_POLICY_PATH
        resolved_schema_path = Path(schema_path) if schema_path else _DEFAULT_SCHEMA_PATH

        policy_statement = resolved_policy_path.read_text(encoding="utf-8").strip()
        schema_obj = json.loads(resolved_schema_path.read_text(encoding="utf-8"))
        schema_json = json.dumps(schema_obj, separators=(",", ":"))

        # Cognito User Pool for ZeroTrace owners / dev testing (no hardcoded physical name).
        self.user_pool = cognito.UserPool(
            self,
            "UserPool",
            self_sign_up_enabled=True,
            sign_in_aliases=cognito.SignInAliases(username=True, email=True),
            auto_verify=cognito.AutoVerifiedAttrs(email=True),
            standard_attributes=cognito.StandardAttributes(
                email=cognito.StandardAttribute(required=True, mutable=True)
            ),
            password_policy=cognito.PasswordPolicy(
                min_length=8,
                require_lowercase=True,
                require_uppercase=True,
                require_digits=True,
                require_symbols=False,
            ),
            account_recovery=cognito.AccountRecovery.EMAIL_ONLY,
            removal_policy=cdk.RemovalPolicy.DESTROY,
        )

        # Public app client for Android / CLI auth using USER_PASSWORD_AUTH and SRP.
        self.user_pool_client = cognito.UserPoolClient(
            self,
            "UserPoolClient",
            user_pool=self.user_pool,
            generate_secret=False,
            auth_flows=cognito.AuthFlow(
                user_password=True,
                user_srp=True,
            ),
            prevent_user_existence_errors=True,
            enable_token_revocation=True,
        )

        # Amazon Verified Permissions Policy Store with STRICT schema validation.
        self.policy_store = avp.CfnPolicyStore(
            self,
            "PolicyStore",
            description="ZeroTrace Cedar authorization policy store for single-use print pickup",
            validation_settings=avp.CfnPolicyStore.ValidationSettingsProperty(
                mode="STRICT"
            ),
            deletion_protection=avp.CfnPolicyStore.DeletionProtectionProperty(
                mode="DISABLED"
            ),
            schema=avp.CfnPolicyStore.SchemaDefinitionProperty(
                cedar_json=schema_json
            ),
        )
        self.policy_store.apply_removal_policy(cdk.RemovalPolicy.DESTROY)

        # Static Cedar policy enforcing single-print, owner approval, attempt lockout, and TTL.
        self.pickup_policy = avp.CfnPolicy(
            self,
            "PickupPrintJobPolicy",
            policy_store_id=self.policy_store.attr_policy_store_id,
            definition=avp.CfnPolicy.PolicyDefinitionProperty(
                static=avp.CfnPolicy.StaticPolicyDefinitionProperty(
                    statement=policy_statement,
                    description=(
                        "Allow PickupPrintJob when max_prints==1, print_count<1, "
                        "owner_approved==true, failed_attempts<max_attempts, now<expires_at."
                    ),
                )
            ),
        )
        self.pickup_policy.apply_removal_policy(cdk.RemovalPolicy.DESTROY)

        self.identity_source: Optional[avp.CfnIdentitySource] = None
        if attach_identity_source:
            self.identity_source = avp.CfnIdentitySource(
                self,
                "CognitoIdentitySource",
                policy_store_id=self.policy_store.attr_policy_store_id,
                principal_entity_type="ZeroTrace::User",
                configuration=avp.CfnIdentitySource.IdentitySourceConfigurationProperty(
                    cognito_user_pool_configuration=avp.CfnIdentitySource.CognitoUserPoolConfigurationProperty(
                        user_pool_arn=self.user_pool.user_pool_arn,
                        client_ids=[self.user_pool_client.user_pool_client_id],
                    )
                ),
            )
            self.identity_source.apply_removal_policy(cdk.RemovalPolicy.DESTROY)

        if create_outputs:
            cdk.CfnOutput(
                self,
                "UserPoolId",
                value=self.user_pool.user_pool_id,
                description="Cognito User Pool ID for ZeroTrace",
            )
            cdk.CfnOutput(
                self,
                "UserPoolClientId",
                value=self.user_pool_client.user_pool_client_id,
                description="Cognito App Client ID (USER_PASSWORD_AUTH + SRP)",
            )
            cdk.CfnOutput(
                self,
                "PolicyStoreId",
                value=self.policy_store.attr_policy_store_id,
                description="Amazon Verified Permissions Policy Store ID",
            )
            cdk.CfnOutput(
                self,
                "PickupPolicyId",
                value=self.pickup_policy.attr_policy_id,
                description="Amazon Verified Permissions PickupPrintJob Cedar Policy ID",
            )

    @property
    def user_pool_id(self) -> str:
        """Return the Cognito User Pool ID token."""
        return self.user_pool.user_pool_id

    @property
    def user_pool_client_id(self) -> str:
        """Return the Cognito User Pool Client ID token."""
        return self.user_pool_client.user_pool_client_id

    @property
    def policy_store_id(self) -> str:
        """Return the AVP Policy Store ID token."""
        return self.policy_store.attr_policy_store_id

    @property
    def policy_store_arn(self) -> str:
        """Return the AVP Policy Store ARN token."""
        return self.policy_store.attr_arn

    def grant_is_authorized(self, grantee: iam.IGrantable) -> iam.Grant:
        """Grant least-privilege AVP authorization evaluation on this policy store."""
        return iam.Grant.add_to_principal(
            grantee=grantee,
            actions=[
                "verifiedpermissions:IsAuthorized",
                "verifiedpermissions:IsAuthorizedWithToken",
            ],
            resource_arns=[self.policy_store.attr_arn],
        )
