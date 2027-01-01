import requests

ALLOWED_HOSTS = {"api.example.com"}

def fetch_url(url):
    if not is_safe_url(url, ALLOWED_HOSTS):
        raise ValueError("blocked")
    return requests.get(url, timeout=5)
