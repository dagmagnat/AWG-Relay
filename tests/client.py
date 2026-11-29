import concurrent.futures
import secrets
import socket
import sys


def exchange(i):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.bind(("198.18.0.2", 0))
    try:
        for size in [0, 16, 32, 64, 148, 256, 1024, 1420, 2000, 8000]:
            data = secrets.token_bytes(size)
            s.sendto(data, ("198.18.0.1", int(sys.argv[1])))
            reply, address = s.recvfrom(65535)
            assert reply == data, (i, size)
            assert address == ("198.18.0.1", int(sys.argv[1])), address
    finally:
        s.close()


with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    list(pool.map(exchange, range(8)))
print("8 clients × 10 datagrams: bytes and reply endpoint preserved")
