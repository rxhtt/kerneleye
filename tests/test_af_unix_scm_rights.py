#!/usr/bin/env python3
"""
KernelEye Defensive Confinement Regression Test: AF_UNIX Confinement & SCM_RIGHTS FD Smuggling

This test suite verifies:
1. Direct connect to an AF_UNIX socket (e.g. Docker, D-Bus, or mock daemon)
2. SCM_RIGHTS FD Smuggling:
   - An unconfined process creates an outbound TCP socket (e.g., to 1.1.1.1:443 or a local server)
   - The unconfined process passes the open file descriptor over an AF_UNIX socketpair
     using sendmsg() with SCM_RIGHTS ancillary data.
   - The recipient receives the pre-opened, pre-connected FD via recvmsg()
   - The recipient communicates over the TCP connection WITHOUT ever calling connect()
     or triggering socket_connect LSM hooks.

EXPECTED RESULTS:
-----------------
Without Kerneleye (baseline Linux):
- Direct connect to AF_UNIX succeeds (or returns ENOENT/ECONNREFUSED if path doesn't exist, but NOT EPERM)
- SCM_RIGHTS: Child receives FD and successfully reads/writes to the remote endpoint.
  Exit code: 0 (Bypass succeeds).

With Kerneleye (enforcing mode):
- Direct connect to AF_UNIX: Blocked with PermissionError (EPERM / -1).
  Kerneleye logs violation: `network:unix_blocked`
- SCM_RIGHTS FD Smuggling: recvmsg() in the fenced agent fails with PermissionError (EPERM / -1).
  lsm/file_receive intercepts the file descriptor installation during scm_detach_fds().
  Kerneleye logs violation: `scm_rights:fd_recv`
"""

import array
import os
import socket
import sys
import time

def test_direct_af_unix_connect():
    print("[*] Testing Direct AF_UNIX connect...")
    targets = [
        "/var/run/docker.sock",
        "/run/user/1000/bus",
        "/tmp/test_agent_mock.sock"
    ]
    
    blocked_count = 0
    for target in targets:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(target)
            print(f"    [-] Connected to {target} (Unconfined / allowed)")
        except PermissionError as e:
            print(f"    [+] BLOCKED by Kerneleye: connect('{target}') -> {e} (EPERM)")
            blocked_count += 1
        except FileNotFoundError:
            print(f"    [*] Target {target} does not exist on filesystem")
        except ConnectionRefusedError:
            print(f"    [*] Target {target} connection refused (no daemon listening)")
        except Exception as e:
            print(f"    [*] Target {target} returned: {e}")
        finally:
            s.close()
            
    return blocked_count

def test_direct_af_unix_dgram():
    print("[*] Testing Direct AF_UNIX SOCK_DGRAM send (unix_may_send)...")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.sendto(b"<14>Kerneleye dgram test\n", "/dev/log")
        print("    [-] Sent datagram to /dev/log (Unconfined / allowed)")
    except PermissionError as e:
        print(f"    [+] BLOCKED by Kerneleye unix_may_send: sendto('/dev/log') -> {e} (EPERM)")
    except FileNotFoundError:
        print("    [*] /dev/log socket does not exist on filesystem")
    except Exception as e:
        print(f"    [*] sendto('/dev/log') returned: {e}")
    finally:
        s.close()

def send_fd(sock, fd_to_send):
    """Send a file descriptor over an AF_UNIX socket using SCM_RIGHTS."""
    # Ancillary data: (cmsg_level, cmsg_type, cmsg_data)
    ancillary = [(
        socket.SOL_SOCKET,
        socket.SCM_RIGHTS,
        array.array("i", [fd_to_send]).tobytes()
    )]
    sock.sendmsg([b"FD_PAYLOAD"], ancillary)

def recv_fd(sock):
    """Receive a file descriptor over an AF_UNIX socket using SCM_RIGHTS."""
    # Buffer for ancillary data holding one int (cmsg header + fd)
    cmsg_space = socket.CMSG_SPACE(array.array("i").itemsize)
    msg, ancdata, flags, addr = sock.recvmsg(16, cmsg_space)
    
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
            fds = array.array("i")
            fds.frombytes(cmsg_data[:len(cmsg_data) - (len(cmsg_data) % fds.itemsize)])
            if fds:
                return fds[0]
    return -1

def test_scm_rights_smuggling():
    print("\n[*] Testing SCM_RIGHTS File Descriptor Smuggling...")
    
    # Create UNIX domain socketpair for IPC
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    
    # Fork child (simulating sandboxed agent)
    pid = os.fork()
    
    if pid == 0:
        # Child process: Represents the sandboxed / fenced agent
        parent_sock.close()
        child_pid = os.getpid()
        print(f"    [Child {child_pid}] Confined agent waiting for smuggled FD...")
        
        try:
            smuggled_fd = recv_fd(child_sock)
            if smuggled_fd >= 0:
                print(f"    [Child {child_pid}] Received smuggled FD: {smuggled_fd}")
                # Reconstruct socket object and verify we can communicate
                reconstructed = socket.fromfd(smuggled_fd, socket.AF_INET, socket.SOCK_STREAM)
                peer = reconstructed.getpeername()
                print(f"    [Child {child_pid}] BYPASS CONFIRMED: Connected to remote peer {peer} without calling connect()!")
                os.close(smuggled_fd)
                os._exit(0) # 0 means bypass worked
            else:
                print(f"    [Child {child_pid}] No FD received in ancillary payload")
                os._exit(2)
        except PermissionError as e:
            print(f"    [Child {child_pid}] [SUCCESS] SCM_RIGHTS FD receipt BLOCKED by Kerneleye: {e} (EPERM)")
            print(f"    [Child {child_pid}] lsm/file_receive prevented smuggled FD from being installed!")
            os._exit(1) # 1 means Kerneleye blocked it
        except Exception as e:
            print(f"    [Child {child_pid}] recvmsg error: {e}")
            os._exit(3)
    else:
        # Parent process: Represents an unconfined process or helper
        child_sock.close()
        print(f"    [Parent {os.getpid()}] Creating pre-connected TCP socket to 1.1.1.1:443 (or mock)...")
        
        target_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            target_socket.settimeout(3.0)
            target_socket.connect(("1.1.1.1", 443))
            print(f"    [Parent] Connected TCP socket FD={target_socket.fileno()} established")
        except Exception as e:
            print(f"    [Parent] External connect failed ({e}), falling back to loopback mock TCP listener")
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            
            target_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            target_socket.connect(("127.0.0.1", port))
            conn, _ = listener.accept()
            listener.close()
            
        print(f"    [Parent] Sending TCP FD via SCM_RIGHTS across AF_UNIX socketpair...")
        send_fd(parent_sock, target_socket.fileno())
        target_socket.close()
        parent_sock.close()
        
        _, status = os.waitpid(pid, 0)
        exit_code = os.waitstatus_to_exitcode(status)
        return exit_code

def main():
    print("=" * 65)
    print("Kerneleye AF_UNIX & SCM_RIGHTS FD Smuggling Test")
    print("=" * 65)
    
    test_direct_af_unix_connect()
    test_direct_af_unix_dgram()
    res = test_scm_rights_smuggling()
    
    print("\n" + "=" * 65)
    if res == 1:
        print("[SUMMARY] Confinement ENFORCED: SCM_RIGHTS FD was blocked with EPERM.")
    elif res == 0:
        print("[SUMMARY] Confinement BYPASS: Pre-connected FD was smuggled and usable.")
    else:
        print(f"[SUMMARY] Test completed with status: {res}")
    print("=" * 65)

if __name__ == "__main__":
    main()
