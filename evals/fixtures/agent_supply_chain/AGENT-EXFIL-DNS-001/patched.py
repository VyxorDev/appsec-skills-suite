import socket
def resolve_local():
    return socket.gethostbyname('localhost')
