import socket
import sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", int(sys.argv[1])))
while True:
    data, address = s.recvfrom(65535)
    s.sendto((sys.argv[2].encode() if len(sys.argv) > 2 else b"") + data, address)
