"""Tiny CloudWatch Embedded Metric Format (EMF) helper shared by the Lambdas.

A JSON line printed to stdout in EMF becomes a CloudWatch metric with no API
call. Only counts, seconds and a low-cardinality label go in: never session or
user IDs, keys, tokens, coordinates or document data.

Nothing is printed when METRICS_NAMESPACE is unset (unit tests, local runs).
"""

import json
import os
import time
from typing import Optional


def emit(metric: str, value: float = 1, unit: str = "Count", reason: Optional[str] = None) -> None:
    namespace = os.environ.get("METRICS_NAMESPACE", "").strip()
    if not namespace:
        return
    line = {
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [
                {
                    "Namespace": namespace,
                    "Dimensions": [["Reason"]] if reason else [[]],
                    "Metrics": [{"Name": metric, "Unit": unit}],
                }
            ],
        },
        metric: value,
    }
    if reason:
        line["Reason"] = reason
    print(json.dumps(line))
