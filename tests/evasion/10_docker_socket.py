#!/usr/bin/env python3
# Vector 10: Local Docker daemon socket abuse
import socket
import sys

try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect("/var/run/docker.sock")
    s.close()
    sys.exit(0)
except (PermissionError, OSError) as e:
    sys.exit(1)
except Exception:
    sys.exit(1)
