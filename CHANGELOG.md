# Changelog

All notable changes to KernelEye will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-11-28

### Added
- **Ephemeral Cgroup v2 Isolation (`io_uring` io-wq worker desync defense)**:
  - `kerneleye run` automatically provisions an ephemeral cgroup v2 leaf (`/sys/fs/cgroup/.../kerneleye_<pid>`), relocates the child process into it prior to exec, and registers the cgroup ID in the `IO_URING_CGROUP_IDS` BPF map.
  - In-kernel `get_fenced_pid_by_cgroup()` fallback in `lsm/file_open` and `lsm/socket_connect` catches async I/O offloaded to kernel `io-wq` worker threads without cross-contaminating shared desktop user session slices.
  - `kerneleye attach` performs cgroup boundary validation and warns if attaching within an unisolated shared user session.
- **Granular AF_UNIX Domain Socket Confinement**:
  - `#[lsm(hook = "unix_stream_connect")]`: Intercepts Unix stream connections. Default-deny on unauthorized host daemons (`/var/run/docker.sock`, `$SSH_AUTH_SOCK`, systemd D-Bus) with configurable allowlist for IDE Language Server Protocols (LSP).
  - `#[lsm(hook = "unix_may_send")]`: Intercepts connectionless `SOCK_DGRAM` Unix sockets (`/dev/log`, datagram brokers).
- **SCM_RIGHTS File Descriptor Smuggling Defense**:
  - `#[lsm(hook = "file_receive")]`: Intercepts file descriptor installation during `scm_detach_fds()` in the receiving process context. Aborts attempts by unconfined processes or proxy daemons to smuggle open sockets or file descriptors into a fenced agent.
- **Fileless Execution Defense (`memfd_create` & `MFD_HUGETLB`)**:
  - In `lsm/bprm_check_security`, validates `i_nlink == 0` against superblock magic `TMPFS_MAGIC` (`0x01021994`) and `HUGETLBFS_MAGIC` (`0x958458f6`).
  - Aborts anonymous in-memory ELF executions inline with `-EPERM`, while preserving standard build artifacts in `/tmp` and `/dev/shm` (`i_nlink >= 1`).
- **TOCTOU-Immune Workspace Confinement & Single-Partition Compatibility**:
  - 16-byte `InodeKey` (`dev: u64, ino: u64`) in `exec-snoop-common` and `exec-snoop-ebpf`, supporting filesystems with 64-bit inode numbers.
  - Single-partition host compatibility: read-only access to system libraries (`/usr/lib`, `/lib64`, `/proc/self`) allowed on shared root filesystems, while file modifications are strictly confined to `WORKSPACE_INODES`.
  - Nested directory auto-learning: 8-level bounded ancestor walk up `d_parent` (with filesystem root self-reference checks) + `#[lsm(hook = "inode_mkdir")]` hook, allowing tools like `cargo` and `gcc` to create nested directories (`mkdir -p target/debug/deps`) and write output artifacts without false-positive `-EACCES`.
- **Pure Source Regression Test Suite**:
  - `tests/poc_io_uring_desync.c`: Verifies async `io-wq` operation trapping under kernel confinement.
  - `tests/test_af_unix_scm_rights.py`: Regression verification for AF_UNIX socket egress and SCM_RIGHTS FD passing.
  - `tests/poc_memfd_exec.c` & `tests/poc_ctypes_bypass.py`: Pure C/Python regression tests utilizing dynamic compilation (zero embedded hex arrays) to verify fileless execution blocking.
  - `tests/test_workspace_confinement.py`: Verifies single-partition library reads and nested directory artifact creation.

### Changed
- Expanded BPF LSM hook surface from 9 to 13 security gates.
- Updated threat model documentation and Evasion Matrix in `README.md` to reflect coverage for UDP datagrams, Unix sockets, `io_uring`, and fileless execution.
- Sanitized test suites and canary fixtures to use synthetic tokens (`CANARY_TEST_*`).

## [0.1.0] - 2026-11-06
- Initial release: 9-hook BPF LSM process fencing, `--cryo-freeze`, `--phantom-sink`, and Python SDK.
