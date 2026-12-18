#!/usr/bin/env python3
"""CDK application entry point for ZeroTrace."""

import os
import sys
from pathlib import Path

import aws_cdk as cdk

# Ensure repo root is importable without shadowing the PyPI `constructs` package.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.append(_REPO_ROOT)

from zerotrace_stack import ZeroTraceStack  # noqa: E402

app = cdk.App()

stack = ZeroTraceStack(
    app,
    "ZeroTraceStack",
    env=cdk.Environment(
        account=os.getenv("CDK_DEFAULT_ACCOUNT"),
        region=os.getenv("ZEROTRACE_REGION", "ap-south-1"),
    ),
)

app.synth()
