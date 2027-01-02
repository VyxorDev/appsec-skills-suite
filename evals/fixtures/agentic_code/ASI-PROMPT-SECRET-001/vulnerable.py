import os

def build():
    system_prompt = f"Use key {os.getenv('API_KEY')}"
    return system_prompt
