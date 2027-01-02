FROM python:3.12-slim
RUN --mount=type=secret,id=api_key cat /run/secrets/api_key > /dev/null
USER 1000
