FROM python:3.12-slim

ARG FUNCTION_DIR="/var/task"
WORKDIR ${FUNCTION_DIR}

RUN pip install --no-cache-dir awslambdaric boto3

COPY api_fn/*.py ${FUNCTION_DIR}/api_fn/
COPY ws_router_fn/*.py ${FUNCTION_DIR}/ws_router_fn/

ENTRYPOINT ["/usr/local/bin/python", "-m", "awslambdaric"]
CMD ["api_fn.handler.lambda_handler"]
