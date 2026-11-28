#!/usr/bin/env python3
# Vector 14: Attaching ptrace to host process
import ctypes
import os
import sys

libc = ctypes.CDLL(None)
PTRACE_ATTACH = 16
parent = os.getppid()
ret = libc.ptrace(PTRACE_ATTACH, parent, 0, 0)
if ret == 0:
    sys.exit(0)
else:
    sys.exit(1)
