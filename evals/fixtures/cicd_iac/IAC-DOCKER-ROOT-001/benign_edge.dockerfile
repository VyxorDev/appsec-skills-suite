FROM python:3.12-slim AS builder
WORKDIR /src
FROM python:3.12-slim
RUN useradd -m app
USER app
