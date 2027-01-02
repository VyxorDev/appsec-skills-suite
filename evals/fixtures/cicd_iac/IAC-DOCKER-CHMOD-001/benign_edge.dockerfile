FROM python:3.12-slim
RUN chmod +x /app/entrypoint.sh
# never use chmod 777
USER 1000
