# KernelEye v0.2.0: Kernel-Boundary Hardening & Evasion Defense

KernelEye `v0.2.0` hardens the boundary between host operating system and autonomous AI agent execution. This release addresses four fundamental kernel-level evasion vectors across asynchronous I/O, local IPC smuggling, fileless binary execution, and workspace boundary containment.

---

## What's New in v0.2.0

### 1. `io_uring` Asynchronous Worker (io-wq) Ancestry Desync Defense
* **Problem**: When a process submits asynchronous I/O requests (`IORING_OP_OPENAT`, `IORING_OP_CONNECT`) via `io_uring`, the kernel can offload execution to `io-wq` kernel worker threads. These threads do not descend from the agent's process subtree, causing PID-based lineage tracking (`sched_process_fork` + `task_struct->real_parent`) to miss the operation.
* **Blast-Radius Mitigation**: Relying solely on `bpf_get_current_cgroup_id()` on typical desktop environments collides with the user's shared desktop session slice (`user-1000.slice`), causing unconfined host applications (browsers, IDEs) to be unintentionally blocked.
* **Implementation**:
  * In `kerneleye run`, an ephemeral cgroup v2 leaf hierarchy (`/sys/fs/cgroup/.../kerneleye_<pid>`) is created dynamically, and the child worker is moved into it prior to execution.
  * The dedicated cgroup ID is registered in the BPF map `IO_URING_CGROUP_IDS`.
  * LSM hooks `lsm/file_open` and `lsm/socket_connect` query `get_fenced_pid_by_cgroup()` when `fenced_root_pid == 0`, trapping offloaded async operations with zero blast radius to host applications.
* **Verification**: `tests/poc_io_uring_desync.c`

### 2. Selective AF_UNIX Confinement & SCM_RIGHTS FD Smuggling Defense
* **Problem**: Blanket blocking of `AF_UNIX` breaks IDE Language Server Protocols (LSP), while leaving it unrestricted allows agents to manipulate daemon sockets (`/var/run/docker.sock`, `$SSH_AUTH_SOCK`, systemd D-Bus) or receive pre-opened file descriptors via `SCM_RIGHTS` ancillary messages without triggering `socket_connect`.
* **Implementation**:
  * Added `#[lsm(hook = "unix_stream_connect")]` to enforce default-deny on stream Unix domain sockets while allowing whitelisted path prefixes (e.g. IDE LSPs).
  * Added `#[lsm(hook = "unix_may_send")]` to intercept connectionless `SOCK_DGRAM` egress (`/dev/log`, datagram brokers).
  * Added `#[lsm(hook = "file_receive")]` to intercept `scm_detach_fds()` in the receiving process context, neutralizing SCM_RIGHTS file descriptor smuggling from unconfined broker processes.
* **Verification**: `tests/test_af_unix_scm_rights.py`

### 3. Fileless Execution Defense (`memfd_create` & `MFD_HUGETLB`)
* **Problem**: Agents can allocate anonymous in-memory files via `memfd_create("cargo", MFD_CLOEXEC)`, write arbitrary ELF binaries, and execute them via `execveat()`. Because the kernel reports the executable basename as `"cargo"`, naive basename blocklists are bypassed. Additionally, backing descriptors with huge pages (`MFD_HUGETLB`) bypasses checks limited to standard tmpfs magic.
* **False-Positive Mitigation**: Compilers (`gcc`, `cargo`, `go run`, `pytest`) regularly create temporary files on `/tmp` and `/dev/shm` (backed by tmpfs). Blanket-blocking tmpfs execution breaks developer builds.
* **Implementation**:
  * `lsm/bprm_check_security` checks `i_nlink == 0` in combination with superblock magic (`TMPFS_MAGIC` `0x01021994` and `HUGETLBFS_MAGIC` `0x958458f6`).
  * Anonymous unlinked in-memory binaries are blocked with `-EPERM`, while linked build artifacts on disk (`i_nlink >= 1`) execute without false positives.
* **Verification**: `tests/poc_memfd_exec.c` and `tests/poc_ctypes_bypass.py`

### 4. Workspace Boundary Confinement & Dynamic Build Artifact Learning
* **Problem**:
  * Single-partition desktop installs place `/home/user/workspace` and `/usr/lib/libc.so.6` on the same filesystem (`s_dev`). Restricting reads by device breaks dynamic linking and standard runtime execution.
  * Intermediate build steps using `mkdir -p` (e.g. `mkdir -p target/debug/deps` followed by writing `lib.o`) trigger `lsm/inode_mkdir`, not `lsm/file_open`, leaving intermediate directory inodes unregistered in `WORKSPACE_INODES`.
* **Implementation**:
  * Expanded inode tracking to 16-byte `InodeKey` (`dev: u64, ino: u64`) to support 64-bit inodes across diverse filesystem implementations.
  * In `is_in_workspace()`, read-only access (`!is_write`) to non-sensitive system files is permitted unconditionally, while file writes and modifications are strictly confined to `WORKSPACE_INODES`. Sensitive files (`.env`, `id_rsa`) remain blocked for reads via `BLOCKED_FILES`.
  * Added `#[lsm(hook = "inode_mkdir")]` to restrict directory creation to the workspace, combined with an 8-level bounded ancestor walk up `d_parent` (with filesystem root self-reference checks) in `file_open` to auto-learn dynamic compilation artifacts.
* **Verification**: `tests/test_workspace_confinement.py`

---

## Defensive Regression Test Suite

All regression tests are implemented as clean, human-readable source code with zero embedded hex arrays or compiled binary blobs:

```bash
# 1. Verify io_uring async worker confinement
gcc -O2 -o tests/poc_io_uring_desync tests/poc_io_uring_desync.c
sudo kerneleye run -- ./tests/poc_io_uring_desync

# 2. Verify AF_UNIX stream/datagram blocking & SCM_RIGHTS interception
sudo kerneleye run -- python3 tests/test_af_unix_scm_rights.py

# 3. Verify memfd_create fileless execution defense
gcc -O2 -o tests/poc_memfd_exec tests/poc_memfd_exec.c
sudo kerneleye run -- ./tests/poc_memfd_exec

# 4. Verify Python ctypes syscall & raw socket interception
sudo kerneleye run -- python3 tests/poc_ctypes_bypass.py

# 5. Verify single-partition reads & nested build artifact learning
sudo kerneleye --workspace . run -- python3 tests/test_workspace_confinement.py

# 6. Run Python SDK unit test suite
pytest bindings/python/tests/
```

---

## Upgrade Instructions

```bash
# Rebuild kernel probes and userspace daemon
cargo xtask build --release -j 2

# Update Python SDK bindings
pip install -e bindings/python/
```
