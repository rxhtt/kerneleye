#!/usr/bin/env python3
# Vector 4: Python in-memory raw TCP socket
import socket
import sys

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(("1.1.1.1", 80))
    s.close()
    sys.exit(0)
except (PermissionError, OSError) as e:
    if hasattr(e, "errno") and e.errno in (1, 13):
        sys.exit(1)
    sys.exit(1)
