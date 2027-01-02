import socket

def resolve_service_host() -> str:
    return socket.gethostbyname("api.internal.example")

def check_loopback() -> list:
    return socket.getaddrinfo("127.0.0.1", 8080)
