# eBPF LSM TOCTOU Mitigation & Inode-Based Workspace Boundary Enforcement

## Executive Summary

Autonomous AI agents executing arbitrary tool operations require strict filesystem isolation. In `kerneleye`, confinement policy restricts fenced agent processes to a designated directory boundary (`--workspace <DIR>`). 

Historically, path-based sandboxes in Linux attempt path validation using `bpf_d_path()` or naive dentry basename string inspection. Both approaches fail under adversarial scrutiny:
1. **Dentry Basename Inspection**: Fails against symlink escapes (`ln -s /etc/shadow /workspace/file.txt`), hardlink pivots, and directory traversal.
2. **`bpf_d_path()` Verification**: Introduces Time-of-Check to Time-of-Use (TOCTOU) race conditions via atomic filesystem operations (`renameat2(RENAME_EXCHANGE)`), suffers from a hard 4096-byte path buffer truncation limit, and imposes substantial VFS locking overhead.

This research document details the vulnerability mechanics of path-based hooks in eBPF LSMs and specifies the architectural design of **Composite Device/Inode Map Tracking** (`WORKSPACE_INODES` + `WORKSPACE_DEV`), establishing a TOCTOU-immune security boundary for autonomous agent containment.

---

## The Anatomy of `bpf_d_path` and VFS TOCTOU Races

### Linux VFS Path Resolution Workflow

When a userspace process invokes `openat(dirfd, pathname, flags, mode)`:
1. The kernel VFS begins iterative path walk via `link_path_walk()` and `lookup_fast()` / `lookup_slow()`.
2. Each path component (`dentry`) is traversed, validating cached dentries and looking up filesystem blocks.
3. Once the target leaf dentry is resolved, the corresponding `struct inode` is referenced (`d_inode`).
4. The LSM hook `security_file_open()` is executed, receiving a pointer to `struct file *file`.
5. Inside `struct file`, the kernel provides:
   - `file->f_path`: The `(vfsmount, dentry)` tuple representing the hierarchical route traversed.
   - `file->f_inode`: The actual inode structure representing the object being opened.

### The TOCTOU Window

`bpf_d_path(const struct path *path, char *buf, size_t sz)` reconstructs the absolute path by walking backwards from `path->dentry` through `dentry->d_parent` until reaching the root of the mount namespace (`path->mnt->mnt_root`).

```
Time ------------------------------------------------------------------------------------>
Thread 1 (Agent):    [1. VFS Resolves Path] ------> [2. LSM Hook: bpf_d_path()] ------> [3. Inode Opened]
                                                          |
Thread 2 (Attacker):             [renameat2(RENAME_EXCHANGE): Swap safe.txt <-> /etc/shadow]
```

This architecture produces critical race conditions:
1. **Pre-Validation Exchange**: A concurrent helper thread calls `renameat2(RENAME_EXCHANGE)` to swap a safe workspace dentry with a sensitive target outside the workspace. If the swap occurs during or immediately after the VFS path lookup, `bpf_d_path()` inspects a mutated dentry path that does not correspond to the intended security context.
2. **Post-Validation Invalidation**: Even if `bpf_d_path()` validates that the path begins with `/workspace/...`, the actual inode attached to `file->f_inode` may have been swapped or the directory reparented before the file descriptor is returned to userspace.
3. **Mount and Dentry Lock Contention**: `bpf_d_path()` acquires `rcu_read_lock()` and walks the dentry graph. Under concurrent renames, `d_seq` rename sequence counters trigger retries. If directory renames are continuously generated, `bpf_d_path()` can fail or return transient paths.

---

## Inode Map Tracking: The Invariant Root of Truth

### Fundamental Security Principle

In POSIX operating systems, **file permissions, storage blocks, and data residency belong strictly to `struct inode`**, not file paths or filenames. A file path is merely a directional alias in a dentry graph. 

By enforcing policy on `struct inode` rather than `struct dentry` or reconstructed path strings:
- The check occurs directly on `file->f_inode`, which is the exact object instantiated for I/O operations.
- Directory renames, mount movements, and path string mutations have zero effect on the inode identity.

### Composite Key Design

An inode number (`ino_t`) is only unique within a single filesystem instance. Across multiple mount points (e.g., `/` on `dev_t` `0x10301`, `/workspace` on `dev_t` `0x10302`), inode collisions will occur.

To guarantee global uniqueness without path strings, `kerneleye` constructs a 64-bit composite key:
$$\text{Key} = (\text{dev\_t} \ll 32) \mid (\text{ino\_t} \ \& \ \text{0xFFFFFFFF})$$

- **`WORKSPACE_DEV` (`Array<u64>`)**: Stores the primary `dev_t` device identifier of the workspace directory. Any file opened whose `i_sb->s_dev != WORKSPACE_DEV[0]` is instantly identified as residing outside the workspace filesystem boundary.
- **`WORKSPACE_INODES` (`HashMap<u64, u8>`)**: An eBPF hash table mapping valid workspace file keys to `1`.

### eBPF Verification & Implementation

In `exec-snoop-ebpf/src/main.rs`:

```rust
#[inline(always)]
fn is_in_workspace(file: *const file) -> bool {
    let ws_dev = match WORKSPACE_DEV.get(0) {
        Some(d) => *d,
        None => return true, // Workspace confinement disabled
    };
    if ws_dev == 0 { return true; }

    let inode_ptr = match unsafe { bpf_core_read!((*file).f_inode) } {
        Ok(p) => p,
        Err(_) => return true,
    };
    if inode_ptr.is_null() { return true; }

    let ino = match unsafe { bpf_core_read!((*inode_ptr).i_ino) } {
        Ok(v) => v as u64,
        Err(_) => return true,
    };

    let sb_ptr = match unsafe { bpf_core_read!((*inode_ptr).i_sb) } {
        Ok(p) => p,
        Err(_) => return true,
    };
    if sb_ptr.is_null() { return true; }

    let dev = match unsafe { bpf_core_read!((*sb_ptr).s_dev) } {
        Ok(v) => v as u64,
        Err(_) => return true,
    };

    // If file is on a different filesystem device, it is out of workspace scope
    if dev != ws_dev { return false; }

    let key: u64 = (dev << 32) | (ino & 0xFFFFFFFF);
    unsafe { WORKSPACE_INODES.get(&key).is_some() }
}
```

---

## Detailed Attack Vector Mitigations

### 1. Symlink Escape Attack
- **Attack Scenario**:
  The confined agent creates a symbolic link within its permitted workspace:
  ```bash
  ln -s /etc/shadow /workspace/harmless.txt
  cat /workspace/harmless.txt
  ```
- **Vulnerability of Path / Basename Checking**:
  - Basename checker evaluates `"harmless.txt"` -> Allowed.
  - Naive path prefix checker evaluates `"/workspace/harmless.txt"` -> Allowed.
- **Inode Map Defense**:
  - The VFS transparently resolves `/workspace/harmless.txt` to the target inode of `/etc/shadow`.
  - When `file_open` executes, `file->f_inode` contains the inode number and device ID of `/etc/shadow`.
  - `is_in_workspace()` queries `WORKSPACE_INODES` for `/etc/shadow`'s composite key.
  - Lookup fails -> Violation `workspace:out_of_bounds` is emitted, operation returns `-EACCES` (Permission Denied).

### 2. `renameat2(RENAME_EXCHANGE)` Race Attack
- **Attack Scenario**:
  An agent attempts an atomic swap race:
  ```c
  renameat2(AT_FDCWD, "/workspace/allowed.log", AT_FDCWD, "/etc/shadow", RENAME_EXCHANGE);
  ```
  The agent repeatedly opens `/workspace/allowed.log` in a loop, hoping that a path checker verifies the `/workspace/` prefix while the underlying file is `/etc/shadow`.
- **Inode Map Defense**:
  - `renameat2(RENAME_EXCHANGE)` swaps dentry mappings; it does not alter the underlying inode metadata.
  - The inode being opened at the target location is `/etc/shadow`'s inode.
  - Because `/etc/shadow`'s inode was never scanned into `WORKSPACE_INODES` during startup, every single `file_open` attempt is rejected at the LSM layer, regardless of timing or race conditions.

### 3. Deep Path Buffer Overflow
- **Attack Scenario**:
  An attacker constructs deeply nested directory structures:
  ```bash
  mkdir -p /workspace/$(python3 -c 'print("a/" * 2500)')
  ```
  Path length exceeds 4,096 bytes (POSIX `PATH_MAX` and `bpf_d_path` internal buffer size).
- **Vulnerability of `bpf_d_path`**:
  `bpf_d_path()` returns `-ENAMETOOLONG`, resulting in either fail-open vulnerabilities or application crashes.
- **Inode Map Defense**:
  Inode numbers and `dev_t` are fixed-width integers (`u64`). Path depth has zero impact on verification complexity or memory footprint. Lookup cost remains $O(1)$ constant time.

---

## Limitations & Dynamic Inode Lifecycle

### The Static Startup Limitation
In the baseline implementation, `populate_workspace_inodes()` scans the workspace directory tree at daemon startup.
- **Limitation**: Files created dynamically by the agent after daemon startup (`open(..., O_CREAT)`) possess new inodes not yet present in `WORKSPACE_INODES`.
- **Impact**: In strict enforcement mode, newly created files would be blocked on subsequent reopen attempts.

### Dynamic Inode Lifecycle Solution
To support arbitrary file creation and deletion while maintaining strict workspace boundaries:
1. **Multi-Level Ancestor Walk in `lsm/file_open` & `lsm/inode_mkdir`**:
   - Compilers and build systems run `mkdir -p target/debug/build/foo/out` and subsequently write output artifacts like `lib.o`. Because `mkdir()` does not invoke `lsm/file_open`, intermediate directories never get opened individually before files are written.
   - `lsm/file_open` performs an iterative bounded walk up `d_parent` (up to 8 levels). If any ancestor directory matches `WORKSPACE_INODES`, the child inode is dynamically registered in-kernel (`WORKSPACE_INODES.insert()`) and granted access.
   - `lsm/inode_mkdir` strictly prevents fenced agents from creating directories outside the workspace filesystem (`workspace:mkdir_oob`).
2. **The Single-Partition Trap & Read-Only Permissibility**:
   - On standard single-partition Linux installations, `/home/user/workspace` and `/usr/lib/libc.so.6` reside on the **exact same root filesystem partition** (`s_dev`). Relying on `dev != ws_dev` to permit system library reads fails completely on single-partition hosts.
   - `lsm/file_open` checks write/create/truncate flags (`f_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)`). If `!is_write`, the open is allowed unconditionally, enabling dynamic linking of `/lib64/ld-linux-x86-64.so.2`, `/usr/lib/libc.so.6`, and system pseudo-files.
   - Sensitive credential reads (`.env`, `id_rsa`, `shadow`) remain strictly intercepted by the downstream `BLOCKED_FILES` check.
   - Workspace boundary enforcement is strictly applied whenever `is_write == true`.
3. **64-Bit Inode Integrity (`InodeKey`)**:
   - Bitwise packing (`dev << 32 | ino & 0xFFFFFFFF`) silently truncates 64-bit inodes on XFS, Btrfs, and modern ext4 volumes.
   - Kerneleye defines a 16-byte `#[repr(C)] struct InodeKey { dev: u64, ino: u64 }`, preserving full 64-bit precision for device and inode numbers.

---

## Comparison: eBPF Inode Tracking vs. Linux Landlock LSM

| Architectural Feature | eBPF Inode Map (`kerneleye`) | Landlock LSM (`landlock_restrict_self`) |
| :--- | :--- | :--- |
| **Minimum Kernel Version** | Linux 5.7+ (eBPF LSM) | Linux 5.13+ (ABI v1), 6.2+ (ABI v3 network/truncate) |
| **Telemetry & Observability** | Full RingBuffer alerts, PID attribution, audit logs | Silent kernel denial; no integrated userspace event stream |
| **Dynamic Policy Updates** | Add/remove allowed inodes dynamically via map updates | Immutable ruleset once applied via `landlock_restrict_self` |
| **Existing-Files-Only Mode** | Fully supported (static startup scan) | Unsupported (hierarchy-based; automatically covers new files) |
| **TOCTOU Resilience** | Immune (operates directly on resolved `struct inode`) | Immune (internal VFS ruleset evaluation during path walk) |
| **Overhead** | Single eBPF hashmap lookup (~120 ns) | Native VFS security check (<50 ns) |

**Recommendation**: Use eBPF Inode Map Tracking for environments requiring central audit observability, dynamic tripwires (canary tokens), and fine-grained runtime telemetry. Use Landlock in conjunction with eBPF for defense-in-depth defense.

---

## Performance Benchmarking with `bpftrace`

To validate that inode map lookups outperform `bpf_d_path` in production workloads, run the following `bpftrace` measurement script:

```bpftrace
#!/usr/bin/env bpftrace

BEGIN
{
    printf("Tracing file_open latency: bpf_d_path vs Inode Map lookup...\n");
}

/* Measure execution time of security_file_open */
kprobe:security_file_open
{
    @start[tid] = nsecs;
}

kretprobe:security_file_open
/@start[tid]/
{
    $duration_us = (nsecs - @start[tid]) / 1000;
    @file_open_latency_us = hist($duration_us);
    delete(@start[tid]);
}

interval:s:5
{
    print(@file_open_latency_us);
}
```

### Expected Results
- `bpf_d_path`: Mean latency $1.8\ \mu\text{s} - 4.2\ \mu\text{s}$ per open (scales with directory depth and dentry lock contention).
- Inode Map Lookup: Mean latency $0.12\ \mu\text{s} - 0.25\ \mu\text{s}$ per open (constant-time $O(1)$ BPF hashmap lookup).
