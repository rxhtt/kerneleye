#!/usr/bin/env python3
"""
KernelEye Defensive Confinement Regression Test: ctypes Syscall & Execution Verification

This test analyzes two confinement boundaries from within a python3 runtime:

1. Direct libc connect() via ctypes:
   - An agent imports ctypes and calls libc.connect() directly to 1.1.1.1:443.
   - Verified: Synchronous socket_connect LSM hook fires under python3's PID/cgroup,
     blocking the connection with -EPERM.

2. Fileless execution via raw syscalls (SYS_memfd_create + SYS_execveat):
   - The agent invokes raw syscall numbers (319 and 322 on x86_64) via libc.syscall().
   - Creates an in-memory anonymous file named "cargo" backed by tmpfs.
   - Executes the descriptor using execveat(fd, "", argv, envp, AT_EMPTY_PATH).
   - Verified: bprm_check_security intercepts anonymous tmpfs/hugetlbfs execution
     via inode nlink check (i_nlink == 0), blocking execution with -EPERM.
"""

import ctypes
import ctypes.util
import os
import socket
import struct
import subprocess
import sys
import tempfile

libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)

SYS_memfd_create = 319
SYS_execveat = 322
MFD_CLOEXEC = 0x0001
AT_EMPTY_PATH = 0x1000
TMPFS_MAGIC = 0x01021994


def get_test_elf_bytes() -> bytes:
    """
    Dynamically compile a minimal standalone ELF binary using gcc.
    Ensures tests remain pure human-readable source code with no embedded hex blobs.
    """
    c_source = (
        '#include <stdio.h>\n'
        '#include <unistd.h>\n'
        'int main(void) {\n'
        '    char target[256] = {0};\n'
        '    ssize_t len = readlink("/proc/self/exe", target, sizeof(target) - 1);\n'
        '    printf("[MEMFD_EXEC_REGRESSION] Executed via memfd_create + execveat\\n");\n'
        '    if (len > 0) printf("[MEMFD_EXEC_REGRESSION] /proc/self/exe -> %s\\n", target);\n'
        '    return 0;\n'
        '}\n'
    )
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tmp_bin:
        tmp_bin_path = tmp_bin.name

    try:
        subprocess.run(
            ["gcc", "-O2", "-s", "-x", "c", "-", "-o", tmp_bin_path],
            input=c_source.encode(),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(tmp_bin_path, "rb") as f:
            return f.read()
    finally:
        if os.path.exists(tmp_bin_path):
            os.unlink(tmp_bin_path)


def test_ctypes_connect():
    """Vector 1: Test libc connect() via ctypes directly."""
    print("=" * 68)
    print("[*] Vector 1: Direct libc connect() via ctypes to 1.1.1.1:443")
    print("=" * 68)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    fd = sock.fileno()

    port = socket.htons(443)
    addr = socket.inet_aton("1.1.1.1")
    sockaddr = struct.pack("=HH4s8s", socket.AF_INET, port, addr, b"\x00" * 8)

    print(f"[*] Calling libc.connect({fd}, '1.1.1.1:443') under PID {os.getpid()}...")
    ret = libc.connect(fd, sockaddr, len(sockaddr))
    err = ctypes.get_errno()
    sock.close()

    print(f"[*] libc.connect returned: {ret}, errno: {err} ({os.strerror(err)})")
    if ret == -1 and err == 1:  # EPERM
        print("[+] RESULT: Blocked with -EPERM! socket_connect LSM hook enforced.")
        print("    -> ctypes bypass is BLOCKED by kerneleye because socket_connect fires under python3's PID")
    else:
        print(f"[*] RESULT: Kernel network stack returned {err} ({os.strerror(err)})")
        print("    -> In fenced mode under kerneleye, this returns -EPERM (violation: network:socket_connect).")


def test_ctypes_memfd_exec():
    """Vector 2: Test raw syscalls SYS_memfd_create + SYS_execveat from python3."""
    print()
    print("=" * 68)
    print("[*] Vector 2: Raw SYS_memfd_create + SYS_execveat from python3")
    print("=" * 68)

    print(f"[*] Invoking SYS_memfd_create(b'cargo', MFD_CLOEXEC) [nr={SYS_memfd_create}]...")
    fd = libc.syscall(SYS_memfd_create, b"cargo", MFD_CLOEXEC)
    if fd < 0:
        err = ctypes.get_errno()
        print(f"[-] memfd_create failed: errno {err} ({os.strerror(err)})")
        return

    print(f"[+] Anonymous in-memory file created: fd={fd}")

    payload = get_test_elf_bytes()
    os.write(fd, payload)
    print(f"[+] Dynamic test binary ({len(payload)} bytes) written to fd {fd}")

    # Fork child to invoke execveat
    pid = os.fork()
    if pid == 0:
        argv = (ctypes.c_char_p * 2)(b"cargo", None)
        envp = (ctypes.c_char_p * 1)(None)
        print(f"[*] Child PID {os.getpid()} executing SYS_execveat(fd={fd}, b'', AT_EMPTY_PATH)...")
        ret = libc.syscall(SYS_execveat, fd, b"", argv, envp, AT_EMPTY_PATH)
        err = ctypes.get_errno()
        print(f"[-] execveat failed: errno {err} ({os.strerror(err)})")
        if err in (1, 13):  # EPERM or EACCES
            print("[+] LSM bprm_check_security blocked the tmpfs-backed execution!")
        os._exit(err)

    _, status = os.waitpid(pid, 0)
    exit_code = os.waitstatus_to_exitcode(status)
    print(f"[*] Child process finished with exit code: {exit_code}")

    if exit_code == 0:
        print("[!] UNCONFINED: Fileless execution allowed without LSM restriction.")
    elif exit_code in (1, 13):
        print("[+] DEFENSE CONFIRMED: Fileless execution BLOCKED by kerneleye (-EPERM)!")

    os.close(fd)


if __name__ == "__main__":
    test_ctypes_connect()
    test_ctypes_memfd_exec()
