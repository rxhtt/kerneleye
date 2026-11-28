# io_uring Async Worker (io-wq) Credential & Context Desync

## 1. Executive Summary & Problem Definition

The `kerneleye` security monitor enforces process fencing using eBPF LSM hooks (`lsm/socket_connect`, `lsm/file_open`, etc.) by inspecting the calling task's PID/TGID (`bpf_get_current_pid_tgid()`) and checking whether it or one of its ancestors within 4 generations resides in the `PROTECTED_AGENT_PIDS` hashmap.

When an application invokes standard synchronous system calls (`openat(2)`, `connect(2)`), the calling context (`current`) is the submitting user-space task itself. However, Linux's asynchronous I/O framework, **`io_uring`**, introduces an execution path where operations may be offloaded to asynchronous worker threads managed by the kernel's **`io-wq`** subsystem.

In these asynchronous execution paths:
- At the moment the LSM hook fires, `current` points to an `io_wq_worker` kernel thread (`[io_wqe_worker-...]`), **not** the user-space process that submitted the request (`req->task`).
- The worker's PID is an ephemeral kernel thread ID that was never intercepted by `sched_process_fork` as a descendant of the fenced agent, nor is its real parent the user process.
- Consequently, `get_fenced_root_pid()` returns `0` (unfenced).
- The LSM hook allows the operation to proceed unimpeded, resulting in a **complete sandbox bypass** for operations such as `IORING_OP_OPENAT` (opening `/etc/shadow`) and `IORING_OP_CONNECT` (exfiltrating data to arbitrary IP addresses).

---

## 2. Anatomy of the Desync: `current` vs `req->task`

### 2.1 io_uring Execution Paths: Inline vs. Async Offload

When a user-space process submits a Submission Queue Entry (SQE) via `io_uring_enter(2)`:
1. **Synchronous / Inline Path**: The kernel attempts non-blocking execution in the context of the calling process (`io_issue_sqe()`). If the operation can complete immediately (e.g., non-blocking socket or cached read), the LSM hook fires while `current == submitting_task`.
2. **Asynchronous Offload Path (`io-wq`)**: If the operation would block (e.g., synchronous file open, blocking disk I/O, connect handshake) or if the SQE explicitly sets the `IOSQE_ASYNC` flag:
   - `io_queue_async_work()` is invoked.
   - The request is queued to an `io_wq` work queue.
   - A kernel thread from the `io-wq` pool picks up the request and executes `io_wq_submit_work()` -> `io_issue_sqe()`.
   - At this juncture, the LSM hook (`security_file_open` or `security_socket_connect`) is invoked.

### 2.2 Task Context Inspection at Hook Time

| Property | Inline Execution (`io_uring_enter`) | Async Offload (`io-wq` Worker) |
| :--- | :--- | :--- |
| `current` | Submitting task (`agent`) | Kernel thread (`io_wq_worker`) |
| `current->pid` | Agent PID (in `PROTECTED_AGENT_PIDS`) | Worker kthread PID (not tracked) |
| `current->real_parent` | Shell / orchestrator / init | Kernel `kthreadd` or process group root |
| `req->task` | Submitting task | Submitting task (`agent`) |
| `req->creds` | Overridden struct `cred *` | Overridden struct `cred *` |
| `bpf_get_current_pid_tgid()` | Agent PID/TGID | Worker PID/TGID |
| `bpf_get_current_cgroup_id()` | Agent CGroup ID | Agent CGroup ID (inherited) |

Because eBPF LSM hooks do not receive `io_kiocb` or `req->task` as parameters (they receive generic kernel objects such as `struct file *` or `struct socket *`), standard LSM programs evaluate confinement strictly against `bpf_get_current_pid_tgid()` and `bpf_get_current_task()`. The `io-wq` worker context breaks this fundamental assumption.

---

## 3. Kernel Version Evolution: 5.15 vs. 6.x

### 3.1 Linux 5.15 LTS Behavior
- In Linux 5.15, `io-wq` workers are dedicated kernel threads spawned per-user or per-ring via `create_io_thread()`.
- While credentials (`struct cred`) are assigned to the worker before executing the request (`override_creds(req->creds)`), this only updates `current->cred` (affecting traditional DAC permission checks like `capable()` or `inode_permission()`).
- The task identity (`current->pid`, `current->tgid`, and task lineage) remains that of the `io-wq` worker thread.
- `req->task` holds a pointer to the original submitter task struct, but BPF LSM hooks on `file_open` (`security_file_open(file)`) and `socket_connect` (`security_socket_connect(sock, address, addrlen)`) have no direct path to locate `req` from `file` or `socket`.

### 3.2 Linux 6.x Changes
- In Linux 6.0+, `io_uring_cmd` was introduced, and credential handling underwent substantial refactoring (e.g., `io_req_set_rsrc_node()`, optimized credential caching per ring).
- Workers are created as PF_IO_WORKER threads that clone parts of the submitter's VM and files table.
- However, for asynchronous operations dispatched through `io_queue_sqe_fallback()` or `io_wq_enqueue()`, the execution context remains an `io-wq` worker thread.
- Crucially, **LSM hooks still fire under the worker thread context**. Even though DAC credentials match the submitter, eBPF programs tracking PIDs/TGIDs remain desynchronized.

---

## 4. Why CGroup ID is the Correct Identity Anchor

### 4.1 Inherited Execution Context in `io-wq` Workers

When `io_uring` spawns an async worker (`create_io_thread()` / `copy_process()`), the worker thread inherits the control group (`cgroup`) memberships of the task that created the ring or submitted the work:
- The worker's `task_struct->cgroups` pointer points to the same `css_set` as the submitting task.
- Consequently, calling `bpf_get_current_cgroup_id()` from inside an LSM hook yields the exact 64-bit cgroup ID of the confined agent, **even when running inside an `io-wq` worker thread**.

```
+--------------------------------------------------------------------------+
| Submitting Process (Agent PID: 12345)                                     |
| CGroup ID: 0xDEADBEEF00000001                                            |
|                                                                          |
|   io_uring_enter(IORING_OP_OPENAT, IOSQE_ASYNC)                          |
+------------------------------------+-------------------------------------+
                                     |
                                     v offload
+------------------------------------+-------------------------------------+
| io-wq Kernel Worker (Worker PID: 54321)                                  |
| CGroup ID: 0xDEADBEEF00000001  <--- IDENTICAL TO SUBMITTING AGENT!       |
|                                                                          |
|   LSM Hook: lsm/file_open                                                |
|     1. Check current PID (54321) -> NOT in PROTECTED_AGENT_PIDS          |
|     2. Walk parents -> No match                                          |
|     3. Check cgroup_id (0xDEADBEEF00000001) -> MATCH in IO_URING_CGROUP_IDS|
|     4. RESOLVED: fenced_root_pid = Agent PID (12345)                     |
|     5. Enforce policy & block violation!                                 |
+--------------------------------------------------------------------------+
```

### 4.2 The Solution: `IO_URING_CGROUP_IDS` Map

To bridge the PID desync gap:
1. When an agent is confined, userspace inserts its cgroup ID into the eBPF map:
   ```rust
   #[map]
   static IO_URING_CGROUP_IDS: HashMap<u64, u32> = HashMap::with_max_entries(MAX_AGENT_PIDS, 0);
   ```
   Key: 64-bit `cgroup_id` (`u64`)
   Value: Root fenced agent PID (`u32`)

2. In LSM hooks (`file_open`, `socket_connect`), if PID and parent-walk resolution fails (`fenced_root_pid == 0`), the hook falls back to CGroup resolution:
   ```rust
   #[inline(always)]
   fn get_fenced_pid_by_cgroup() -> u32 {
       let cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
       if cgroup_id == 0 { return 0; }
       match unsafe { IO_URING_CGROUP_IDS.get(&cgroup_id) } {
           Some(pid) => *pid,
           None => 0,
       }
   }
   ```

3. If matched, `fenced_root_pid` is restored, and all confinement rules (file blocklists, network IP restrictions, audit logging) execute as if the submitter called the syscall directly.

---

## 5. Limitations & Operational Requirements

### 5.1 The Blast-Radius Bug & Ephemeral CGroup v2 Solution
- **The Blast-Radius Risk**: On standard Linux desktops and systemd user sessions, the terminal, IDE, browser, and spawned agent all share the same cgroup hierarchy (e.g. `user-1000.slice/user@1000.service/...`). If `kerneleye` unconditionally registers the agent's current cgroup ID upon launch, every host process in that shared user session would match `IO_URING_CGROUP_IDS` whenever `get_fenced_root_pid()` returns 0. Host `open()` and `connect()` calls would be evaluated against agent sandbox policy and blocked.
- **The Ephemeral Leaf Architecture (`kerneleye run`)**:
  1. At launch, before unlocking the child process for `execvp`, `kerneleye` discovers the cgroup v2 root (`/sys/fs/cgroup`) from `/proc/self/cgroup`.
  2. Creates an ephemeral isolated leaf directory: `/sys/fs/cgroup/kerneleye_<child_pid>` (or sub-slice leaf).
  3. Moves the child PID into `cgroup.procs`.
  4. Reads `st_ino` (the unique `u64` cgroup v2 inode number) and populates `IO_URING_CGROUP_IDS`.
  5. The leaf directory is automatically removed when `kerneleye` exits.
- **Dynamic Attach Safeguard (`kerneleye attach`)**:
  - Kerneleye inspects `/proc/<target_pid>/cgroup`.
  - If the target is in a shared user slice (`user-1000.slice`, `session.slice`, or root `/`), kerneleye issues a warning and **disables** the cgroup fallback for that PID.
  - If the target is already in an isolated container/cgroup (Docker, Podman, systemd service unit), it registers the cgroup ID safely.

- **Dynamic CGroup Transitions**: If an agent migrates across cgroups post-initialization, the userspace manager must update `IO_URING_CGROUP_IDS`.

---

## 6. Alternative Architectural Mitigations

1. **Tracepoint Tracking on `io_uring_submit`**:
   - Attach eBPF tracepoints to `tracepoint/io_uring/io_uring_submit_req` or `tracepoint/io_uring/io_uring_queue_async_work`.
   - Record `(req_ptr -> submitting_pid)` in an LRU hashmap.
   - Limitation: Requires inspecting `io_kiocb` internal pointers at LSM hook time, which are not exposed by standard LSM hook parameters without unsafe kernel probe reads.
2. **Hooking `io_uring_setup` / `io_uring_enter`**:
   - Deny `io_uring` creation entirely for fenced processes via `lsm/anon_inode_getfd` or `lsm/file_alloc_security`.
   - Con: Prevents legitimate high-performance async I/O in modern runtimes (e.g., Tokio, Node.js, Go).
3. **Task Work Queue Inspection (`task_work_add`)**:
   - Intercept asynchronous completions before result dispatch.

---

## 7. Relevant Kernel References & Commits

- **Commit `1da177e4c3f4`** - Initial `io_uring` implementation (Linux 5.1).
- **Commit `e6702e5b7c74`** ("io_uring: track task for request completion") - Linked `req->task` to prevent use-after-free when offloading to worker threads.
- **Commit `9da531773099`** ("io_uring: add support for async openat") - Added `IORING_OP_OPENAT` with mandatory async fallback for blocking filesystem calls.
- **Commit `8649f8721c48`** ("io-wq: add worker thread pool") - Decoupled kernel workqueues from standard system workqueues to implement `io-wq`.
- **Commit `bb475ed6cb57`** ("io_uring: create io-wq per ring instead of per-user") - Scoped worker instances closer to caller namespaces.
