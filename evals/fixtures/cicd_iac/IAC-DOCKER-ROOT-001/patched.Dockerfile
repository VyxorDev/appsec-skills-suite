FROM python:3.12-slim
WORKDIR /app
USER 1000:1000
CMD ["python", "app.py"]
