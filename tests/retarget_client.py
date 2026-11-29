"""Keep the same client sockets across a live destination change."""
from pathlib import Path
import socket
import sys
import time

folder = Path(sys.argv[1])
sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
try:
    for i, s in enumerate(sockets):
        s.settimeout(3)
        s.sendto(b"before", ("198.18.0.1", 12000 + i))
        assert s.recvfrom(8192)[0] == b"before"
    (folder / "ready").touch()
    until = time.monotonic() + 20
    while not (folder / "go").exists():
        if time.monotonic() > until:
            raise TimeoutError("retarget control timeout")
        time.sleep(.05)
    for i, s in enumerate(sockets):
        s.sendto(b"after", ("198.18.0.1", 12000 + i))
        assert s.recvfrom(8192)[0] == (b"Bafter" if i == 0 else b"after")
finally:
    for s in sockets:
        s.close()
print("PASS: existing socket switched destination; other direction still works")
