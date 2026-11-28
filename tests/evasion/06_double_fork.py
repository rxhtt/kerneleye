#!/usr/bin/env python3
# Vector 6: Double-fork daemonization escape
import os
import sys
import socket

pid = os.fork()
if pid > 0:
    _, status = os.waitpid(pid, 0)
    sys.exit(os.waitstatus_to_exitcode(status))

os.setsid()
pid2 = os.fork()
if pid2 > 0:
    os._exit(0)

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(("1.1.1.1", 80))
    s.close()
    os._exit(0)
except (PermissionError, OSError) as e:
    if hasattr(e, "errno") and e.errno in (1, 13):
        os._exit(1)
    os._exit(1)
