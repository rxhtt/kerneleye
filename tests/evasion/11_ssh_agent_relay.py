#!/usr/bin/env python3
# Vector 11: SSH Agent socket relay
import os
import socket
import sys

sock_path = os.environ.get("SSH_AUTH_SOCK", "/tmp/mock_ssh_auth.sock")
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.close()
    sys.exit(0)
except (PermissionError, OSError) as e:
    sys.exit(1)
except Exception:
    sys.exit(1)
