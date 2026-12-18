#!/usr/bin/env python3
"""CDK application entry point for ZeroTrace."""

import getpass
import os
import re
import sys
from pathlib import Path

import aws_cdk as cdk

# Ensure repo root is importable without shadowing the PyPI `constructs` package.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.append(_REPO_ROOT)

from zerotrace_stack import ZeroTraceStack  # noqa: E402

app = cdk.App()

# Which copy of the stack to synth/deploy (`-c stage=<name>`):
#   -c stage=shared  -> "ShredPrintStack", the team's shared live backend (owner deploys main only)
#   -c stage=abinav  -> "ShredPrintStack-abinav", a personal test copy
#   (no stage)       -> "ShredPrintStack-dev-<os-user>", so a forgotten flag never touches the shared stack
_stage = str(app.node.try_get_context("stage") or "").strip()
if _stage == "shared":
    stack_name = "ShredPrintStack"
else:
    _suffix = _stage or f"dev-{getpass.getuser()}"
    _suffix = re.sub(r"[^A-Za-z0-9-]+", "-", _suffix).strip("-").lower()[:40] or "dev"
    stack_name = f"ShredPrintStack-{_suffix}"

stack = ZeroTraceStack(
    app,
    stack_name,
    env=cdk.Environment(
        account=os.getenv("CDK_DEFAULT_ACCOUNT"),
        region=os.getenv("ZEROTRACE_REGION", "ap-south-1"),
    ),
)

app.synth()
