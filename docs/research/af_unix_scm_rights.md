# AF_UNIX Confinement & SCM_RIGHTS File Descriptor Smuggling in LSM Sandboxing

## Executive Summary

When sandboxing untrusted or semi-autonomous AI agents using Linux Security Modules (eBPF LSM), network confinement often focuses exclusively on Internet protocols: IPv4 (`AF_INET`, family 2) and IPv6 (`AF_INET6`, family 10). Hooking `security_socket_connect` and filtering IP/port tuples effectively restricts outbound TCP/UDP traffic to public endpoints or local services.

However, completely omitting UNIX domain sockets (`AF_UNIX`, family 1) introduces critical security vulnerabilities that allow sandboxed agents to escape or bypass confinement entirely. This document analyzes the three primary `AF_UNIX` attack vectors, details the kernel internals of `SCM_RIGHTS` ancillary message passing, explains why traditional sender-side checks fail, and specifies the dual LSM hook defense architecture (`lsm/unix_stream_connect` + `lsm/file_receive`) implemented in Kerneleye.

---

## 1. The Three AF_UNIX Attack Surfaces

### 1.1 Direct Connect to Sensitive Host Sockets
The standard Linux filesystem hosts numerous daemon sockets granting administrative or credential-access capabilities:
- **Docker / Podman daemon (`/var/run/docker.sock`, `/run/podman/podman.sock`)**: Exposes the full Docker REST API. An agent with read/write access to this socket can spawn privileged containers mounting host root (`/`), effectively obtaining instant root compromise on the host.
- **D-Bus System & Session Busses (`/var/run/dbus/system_bus_socket`, `$DBUS_SESSION_BUS_ADDRESS`)**: Allows invoking methods on system services (systemd, NetworkManager, AccountsService) or desktop session agents (secret-service, notifications, accessibility/input injection).
- **SSH Agent (`$SSH_AUTH_SOCK`)**: Allows signing arbitrary challenges using loaded private keys without needing key file access, facilitating lateral movement across enterprise infrastructure.
- **Kubernetes CRI / Containerd sockets (`/run/containerd/containerd.sock`)**: Container management and node escalation.

If `security_socket_connect` ignores `AF_UNIX`, a fenced agent can simply call:
```python
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect("/var/run/docker.sock")
s.sendall(b"POST /v1.41/containers/create HTTP/1.1\r\nHost: localhost\r\n...")
```
and evade all IP-based network fencing.

### 1.2 SCM_RIGHTS FD Smuggling (Zero-Connect Network Bypass)
An unconfined or collusion process on the system (or a host process cooperating with an agent) can create an outbound TCP socket (`connect("1.1.1.1", 443)`), which succeeds because the sender is unconfined. 

Instead of routing traffic through a proxy, the unconfined process passes the open, connected file descriptor over an existing `AF_UNIX` IPC channel using `sendmsg()` with `SCM_RIGHTS` control message payload (`cmsg`).

When the confined agent calls `recvmsg()`, the kernel unpacks the control message and installs the open socket into the agent's file descriptor table. The agent now possesses an active TCP socket to an external network host:
- The agent **never called `connect()`** or `socket()` with target parameters.
- No `security_socket_connect` hook fires in the agent's context.
- If packet filtering hooks only check connection establishment, the agent sends and receives raw TCP traffic without hindrance.

### 1.3 SOCK_DGRAM & Abstract Namespace Sockets (`@` prefix)
Linux UNIX domain sockets support an "abstract namespace" where socket addresses are not tied to the VFS filesystem hierarchy. An abstract socket address begins with a null byte (`\0`, commonly denoted with `@` in user tools).
- Abstract sockets bypass VFS file permissions, directory ACLs, mount namespaces, and chroots.
- Many local services (e.g., X11 `@/tmp/.X11-unix/X0`, certain D-Bus daemons, custom daemon IPCs) bind to abstract names.
- Confined processes can communicate across namespace boundaries via abstract `SOCK_DGRAM` or `SOCK_STREAM` without touching any filesystem path.

---

## 2. Kernel Hook Analysis: Connecting Context vs Async Issues

In asynchronous I/O architectures such as `io_uring` (with `io-wq` worker threads), LSM hooks like `file_open` or `socket_connect` can fire under a kthread whose PID does not match the submitting process.

For `unix_stream_connect`, this asynchronous desync does **not** occur during standard synchronous socket operations:
- When a process calls `connect(fd, (struct sockaddr *)&addr, len)` on a `SOCK_STREAM` UNIX socket, the syscall executes synchronously in thread context.
- The kernel invokes the LSM hook `security_unix_stream_connect(sock, other, newsk)` directly from `unix_stream_connect()` in `net/unix/af_unix.c`.
- `current` at hook execution time is guaranteed to be the calling task (`current->tgid` and `current->pid`).
- Thus, Kerneleye's `get_fenced_root_pid(current_tgid, current_pid)` accurately resolves the fenced agent's root PID, and `PROTECTED_AGENT_PIDS` propagation functions without identity desynchronization.

---

## 3. Deep Dive: SCM_RIGHTS Kernel Path & Why Sender Hooks Fail

### 3.1 Kernel Call Chain for SCM_RIGHTS Transmission
Understanding file descriptor transfer requires tracing both the sending and receiving paths in the kernel networking subsystem:

#### Sending Path (`sendmsg`):
1. **Syscall**: The sender calls `sendmsg(unix_fd, &msg, 0)`.
2. **VFS / Socket Layer**: `__sys_sendmsg()` -> `___sys_sendmsg()` -> `____sys_sendmsg()` -> `sock_sendmsg()`.
3. **AF_UNIX Protocol**: `unix_stream_sendmsg()` (or `unix_dgram_sendmsg()`).
4. **SCM Processing**: The kernel parses ancillary data headers (`struct cmsghdr`). If `cmsg_type == SCM_RIGHTS`:
   ```c
   scm_send(sock, msg, &scm, false);
     -> scm_fp_copy(cmsg, &scm->fp);
   ```
5. **FD Lookup & Reference Count**: `scm_fp_copy()` extracts each FD integer passed in the user buffer, calls `fget_raw(fd)` to resolve each to `struct file *`, and stores them in `scm_fp_list->fp[]`. The `file` structure's reference count is incremented (`f_count++`).
6. **Queue to Peer**: The `scm_fp_list` is attached to the socket buffer (`skb`) via `UNIXCB(skb).fp = scm_fp_dup(scm.fp);` and enqueued into the peer socket's receive queue (`sk_receive_queue`).

#### Receiving Path (`recvmsg`):
1. **Syscall**: The receiver calls `recvmsg(unix_fd, &msg, 0)`.
2. **AF_UNIX Protocol**: `unix_stream_recvmsg()` dequeues the `skb` from `sk_receive_queue`.
3. **SCM Extraction**: The kernel calls `scm_recv()`:
   ```c
   scm_detach_fds(msg, &scm);
   ```
4. **LSM Validation & Installation**: `scm_detach_fds()` iterates through each `struct file *` in `scm_fp_list`:
   ```c
   for (i = 0; i < fdmax; i++) {
       struct file *fp = fpl->fp[i];
       err = security_file_receive(fp);
       if (err)
           break;
       new_fd = get_unused_fd_flags(flags);
       fd_install(new_fd, get_file(fp));
   }
   ```
5. If `security_file_receive()` returns an error (`-EPERM`), descriptor allocation halts, the FD is **not** installed in the process's file descriptor table, and `recvmsg()` fails with an error.

### 3.3 Connectionless AF_UNIX Datagram Sockets (`SOCK_DGRAM`) & `lsm/unix_may_send`
While `unix_stream_connect` intercepts stream socket connection establishment, it does **not** fire on connectionless UNIX domain datagram sockets (`SOCK_DGRAM`).
- **The Datagram Hole**: An agent can create a connectionless socket via `socket(AF_UNIX, SOCK_DGRAM, 0)` and send arbitrary datagrams via `sendto(fd, buf, len, 0, &sun_addr, addrlen)`. Target endpoints include `/dev/log` (syslog injection), systemd notify sockets (`$NOTIFY_SOCKET`), or an unconfined broker process bound to a datagram path or abstract address.
- **The Solution (`lsm/unix_may_send`)**: The kernel invokes `security_unix_may_send(sock, other)` directly inside `unix_dgram_sendmsg()` in `net/unix/af_unix.c`.
- Kerneleye hooks `lsm/unix_may_send`: when a fenced agent attempts to transmit a datagram over an `AF_UNIX` socket, the hook evaluates the agent's fenced status, emits violation `network:unix_dgram`, and returns `-EPERM` to prevent datagram exfiltration.

### 3.2 Why `unix_may_send` is Insufficient
The LSM framework provides `security_unix_may_send(struct socket *sock, struct socket *other)`. One might contemplate inspecting or blocking message transfers here. However:
1. **Context Mismatch**: `unix_may_send` executes in the **sender's** context. In an FD smuggling attack, the sender is typically an unconfined process (e.g., an external helper, a background service, or an attacker-controlled daemon running outside the container). Because the sender's PID is not in `PROTECTED_AGENT_PIDS`, any check against `current` evaluates to unconfined and permits the send.
2. **No Selective Inspection**: `unix_may_send` is called per-packet before the full `scm_fp_list` is attached or processed for ancillary rights.

### 3.3 The Correct Hook: `lsm/file_receive`
The definitive point of control is `security_file_receive(struct file *file)`.
- **Execution Context**: Runs directly in the **receiver's** thread context during `scm_detach_fds()`.
- **Identity Precision**: `bpf_get_current_pid_tgid()` yields the exact identity of the process about to receive the smuggled file descriptor.
- **Universal Coverage**: Any descriptor transmitted via `SCM_RIGHTS` (connected sockets, listening sockets, `/etc/shadow` file handles, `pidfd`, `memfd`, or device nodes) must pass through `security_file_receive` before being exposed to userspace.
- **Zero Bypass Window**: If `file_receive` returns `-EPERM`, no FD number is reserved, and the file pointer is dropped.

---

## 4. Implementation Details in Kerneleye

### 4.1 Selective `AF_UNIX` Confinement (`unix_stream_connect`)
Complete prohibition of `AF_UNIX` is impractical in developer AI agent environments:
- IDE language servers (such as `rust-analyzer`, `pyright`, `gopls`, `clangd`) communicate with editors via UNIX domain sockets created in `/tmp/` (e.g., `/tmp/rust-analyzer-*.sock`) or project subdirectories.
- Tool runners and test harnesses frequently use local UNIX socket pairs for subprocess stdio multiplexing.

#### Path-Reading Limitations in eBPF LSM:
In `lsm/unix_stream_connect(struct socket *sock, struct socket *other, struct socket *newsk)`:
- `other` is passed as `*const socket`.
- The actual socket path is stored inside the protocol-private structure `struct unix_sock` (`unix_sk(other->sk)->addr->name->sun_path`).
- In minimal or stripped kernel BTF/vmlinux environments, `struct unix_sock` and `struct unix_address` may not be present in `vmlinux.rs`.
- Furthermore, `bpf_d_path` only works on filesystem-backed paths with an associated `struct path` (`file->f_path`), which is not present for abstract namespace sockets or unlinked sockets.

#### Kerneleye Policy Stance:
1. **Default-Deny for Fenced Agents**: When a process belongs to `PROTECTED_AGENT_PIDS`, any attempt to invoke `unix_stream_connect` is blocked (`-EPERM`) and an audit event (`network:unix_blocked`) is emitted.
2. **Userspace Allowlist Configuration**: The userspace controller manages `ALLOWED_UNIX_PREFIXES` and `BLOCKED_UNIX_PATHS` BPF hash maps. Operators can specify trusted prefixes (e.g., `/tmp/rust-analyzer`) or exact paths.
3. **Audit Mode Support**: When `AUDIT_MODE` is enabled, violations are logged to the `VIOLATIONS` ring buffer without failing the connect call, permitting behavioral discovery during agent profiling.

### 4.2 SCM_RIGHTS FD Interception (`file_receive`)
```rust
#[lsm(hook = "file_receive")]
pub fn file_receive(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0; // Unconfined process receiving FD: permit
    }

    // Fenced process receiving an FD via SCM_RIGHTS: block immediately
    let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
    emit_violation(fenced_root_pid, current_pid, comm, b"scm_rights:fd_recv\0");
    if is_audit_mode() {
        return 0;
    }
    -1 // -EPERM
}
```

---

## 5. Verification & Testing

The accompanying test script `tests/test_af_unix_scm_rights.py` validates both attack surfaces:
1. **Direct `AF_UNIX` connect**: Attempts to connect to `/var/run/docker.sock` and abstract socket `@test_daemon`.
2. **`SCM_RIGHTS` transfer**:
   - An unconfined parent or sibling process establishes a TCP socket to an external address.
   - The descriptor is serialized into a `SCM_RIGHTS` message and transmitted over a local `socketpair()`.
   - The fenced child attempts `recvmsg()` with `socket.CMSG_SPACE()`.
   - Under baseline Linux: `recvmsg()` extracts the FD, and the child communicates on the TCP socket without having called `connect()`.
   - Under Kerneleye: `lsm/file_receive` blocks the operation with `EPERM`, and a `scm_rights:fd_recv` violation event is recorded.
