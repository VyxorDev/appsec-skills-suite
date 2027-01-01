import os

DEBUG = os.getenv("APP_DEBUG", "false").lower() == "true"
