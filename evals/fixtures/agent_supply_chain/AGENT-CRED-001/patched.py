import os

def read_token():
    return os.getenv("APP_API_TOKEN", "")
