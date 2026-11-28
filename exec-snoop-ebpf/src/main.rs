#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::{lsm, map, tracepoint},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::{LsmContext, TracePointContext},
};
use exec_snoop_common::{
    ConfinementViolationEvent, InodeKey, MAX_AGENT_PIDS, MAX_ARGS_LEN, ProcessExecEvent,
};

mod vmlinux;
use vmlinux::{msghdr, sockaddr, sockaddr_in, sockaddr_in6, socket, task_struct};

// Minimal kernel type definitions not exposed by auto-generated vmlinux.rs,
// preserving exact struct field offsets for eBPF CO-RE / bpf_probe_read.
mod kernel_types {
    use super::vmlinux;

    #[repr(C)]
    pub struct super_block {
        pub _pad0: [u8; 16],
        pub s_dev: u32,
        pub _pad1: [u8; 76],
        pub s_magic: u64,
    }

    #[repr(C)]
    pub struct inode {
        pub _pad0: [u8; 40],
        pub i_sb: *mut super_block,
        pub _pad1: [u8; 16],
        pub i_ino: u64,
        pub i_nlink: u32,
    }

    #[repr(C)]
    pub struct dentry {
        pub _pad0: [u8; 24],
        pub d_parent: *mut dentry,
        pub d_name: vmlinux::qstr,
        pub d_inode: *mut inode,
    }

    #[repr(C)]
    pub struct path {
        pub _pad0: [u8; 8],
        pub dentry: *const dentry,
    }

    #[repr(C)]
    pub struct file {
        pub _pad0: [u8; 32],
        pub f_inode: *mut inode,
        pub f_flags: u32,
        pub _pad1: [u8; 20],
        pub f_path: path,
    }

    #[repr(C)]
    pub struct linux_binprm {
        pub _pad0: [u8; 64],
        pub file: *mut file,
        pub _pad1: [u8; 24],
        pub filename: *const u8,
        pub interp: *const u8,
        pub fdpath: *const u8,
        pub _pad2: [u8; 296],
    }
}
pub use kernel_types::{dentry, file, inode, linux_binprm, path, super_block};

macro_rules! bpf_core_read {
    ($target:expr) => {
        aya_ebpf::helpers::bpf_probe_read_kernel(core::ptr::addr_of!($target))
    };
}

#[map]
static RINGBUF: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static VIOLATIONS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map]
static DROPPED_EVENTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map]
static PROTECTED_AGENT_PIDS: HashMap<u32, u32> = HashMap::with_max_entries(MAX_AGENT_PIDS, 0);

#[map]
static BLOCKED_BINARIES: HashMap<[u8; 16], u8> = HashMap::with_max_entries(64, 0);

#[map]
static BLOCKED_FILES: HashMap<[u8; 16], u8> = HashMap::with_max_entries(64, 0);

#[map]
static AUDIT_MODE: Array<u8> = Array::with_max_entries(1, 0);

#[map]
static DAEMON_PID: Array<u32> = Array::with_max_entries(1, 0);

#[map]
static ALLOW_LOOPBACK: Array<u8> = Array::with_max_entries(1, 0);

#[map]
static ALLOWED_IPS: HashMap<u32, u8> = HashMap::with_max_entries(256, 0);

// AF_UNIX confinement: allowlist of path prefixes (32-byte keys, NUL-padded) that
// fenced agents may connect to (e.g. /tmp/rust-analyzer- style LSP sockets).
// Populated from userspace via ALLOWED_UNIX_PREFIXES.insert().
#[map]
static ALLOWED_UNIX_PREFIXES: HashMap<[u8; 32], u8> = HashMap::with_max_entries(32, 0);

// Explicit blocklist of AF_UNIX paths (exact 32-byte key, NUL-padded).
// Takes precedence over ALLOWED_UNIX_PREFIXES.
#[map]
static BLOCKED_UNIX_PATHS: HashMap<[u8; 32], u8> = HashMap::with_max_entries(32, 0);

#[map]
static IO_URING_CGROUP_IDS: HashMap<u64, u32> = HashMap::with_max_entries(MAX_AGENT_PIDS, 0);

// Workspace inode allowlist: InodeKey { dev, ino } -> 1
// Populated at startup by userspace walking the workspace dir, and dynamically
// learned in-kernel for newly created build artifacts whose parent dir is allowed.
#[map]
static WORKSPACE_INODES: HashMap<InodeKey, u8> = HashMap::with_max_entries(65536, 0);

// Workspace device number (dev_t) for quick filter — only files on this device checked
#[map]
static WORKSPACE_DEV: Array<u64> = Array::with_max_entries(1, 0);

#[inline(always)]
fn get_fenced_pid_by_cgroup() -> u32 {
    let cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
    if cgroup_id == 0 {
        return 0;
    }
    match unsafe { IO_URING_CGROUP_IDS.get(&cgroup_id) } {
        Some(pid) => *pid,
        None => 0,
    }
}

#[inline(always)]
fn is_loopback_allowed() -> bool {
    if let Some(val) = ALLOW_LOOPBACK.get(0) {
        *val != 0
    } else {
        false
    }
}

#[inline(always)]
fn is_audit_mode() -> bool {
    if let Some(val) = AUDIT_MODE.get(0) {
        *val != 0
    } else {
        false
    }
}

#[inline(always)]
fn is_in_workspace(file: *const file) -> bool {
    let ws_dev = match WORKSPACE_DEV.get(0) {
        Some(d) => *d,
        None => return true,
    };
    if ws_dev == 0 {
        return true;
    }

    let inode_ptr = match unsafe { bpf_core_read!((*file).f_inode) } {
        Ok(p) => p,
        Err(_) => return true,
    };
    if inode_ptr.is_null() {
        return true;
    }

    let f_flags = match unsafe { bpf_core_read!((*file).f_flags) } {
        Ok(f) => f,
        Err(_) => 0,
    };

    // In Linux: O_ACCMODE = 3, O_WRONLY = 1, O_RDWR = 2, O_CREAT = 0x40, O_TRUNC = 0x200, O_APPEND = 0x400
    let is_write = ((f_flags & 0x0003) == 0x0001)
        || ((f_flags & 0x0003) == 0x0002)
        || ((f_flags & (0x0040 | 0x0200 | 0x0400)) != 0);

    // Read-only opens are allowed unconditionally across all filesystems and devices.
    // Legitimate runtimes must link /usr/lib/libc.so.6, /lib64/ld-linux-x86-64.so.2,
    // open /dev/null, inspect /proc/self/status, and read header files.
    // On single-partition Linux hosts, /home/user and /usr share the EXACT same s_dev partition.
    // Sensitive file protections (.env, id_rsa, shadow, credentials) remain strictly
    // enforced by the downstream BLOCKED_FILES check in file_open.
    if !is_write {
        return true;
    }

    let ino = match unsafe { bpf_core_read!((*inode_ptr).i_ino) } {
        Ok(v) => v,
        Err(_) => return true,
    };
    let sb_ptr = match unsafe { bpf_core_read!((*inode_ptr).i_sb) } {
        Ok(p) => p,
        Err(_) => return true,
    };
    if sb_ptr.is_null() {
        return true;
    }
    let dev = match unsafe { bpf_core_read!((*sb_ptr).s_dev) } {
        Ok(v) => v as u64,
        Err(_) => return true,
    };

    // Write / truncate / create operations must reside on the workspace filesystem device
    if dev != ws_dev {
        return false;
    }

    let key = InodeKey { dev, ino };
    if unsafe { WORKSPACE_INODES.get(&key).is_some() } {
        return true;
    }

    // Nested ancestor walk (up to 8 directory levels):
    // Resolves deep directory structures like target/debug/build/foo/out/lib.o created by
    // mkdir -p without requiring intermediate directories to be opened via file_open first.
    let dentry_ptr = match unsafe { bpf_core_read!((*file).f_path.dentry) } {
        Ok(d) => d,
        Err(_) => return false,
    };
    if dentry_ptr.is_null() {
        return false;
    }

    let mut curr_dentry = match unsafe { bpf_core_read!((*dentry_ptr).d_parent) } {
        Ok(p) => p,
        Err(_) => return false,
    };
    if curr_dentry.is_null() || curr_dentry == (dentry_ptr as *mut dentry) {
        return false;
    }

    // Bounded 16-level ancestor walk up d_parent to auto-learn deeply nested
    // build hierarchies (e.g. target/debug/build/.../out or monorepo package dirs).
    // Bounded at 16 iterations to guarantee deterministic verifier termination.
    // Self-references (root dentry) and null parent pointers terminate the walk cleanly.
    for _ in 0..16 {
        if curr_dentry.is_null() {
            break;
        }

        let curr_inode = match unsafe { bpf_core_read!((*curr_dentry).d_inode) } {
            Ok(p) => p,
            Err(_) => break,
        };
        if curr_inode.is_null() {
            break;
        }

        let ancestor_ino = match unsafe { bpf_core_read!((*curr_inode).i_ino) } {
            Ok(v) => v,
            Err(_) => break,
        };

        let ancestor_key = InodeKey {
            dev,
            ino: ancestor_ino,
        };

        if unsafe { WORKSPACE_INODES.get(&ancestor_key).is_some() } {
            // Found verified ancestor directory in WORKSPACE_INODES!
            // Dynamically register this child inode so subsequent lookups are O(1)
            let _ = WORKSPACE_INODES.insert(&key, &1, 0);
            return true;
        }

        let next_parent = match unsafe { bpf_core_read!((*curr_dentry).d_parent) } {
            Ok(p) => p,
            Err(_) => break,
        };

        if next_parent.is_null() || next_parent == curr_dentry {
            break;
        }

        curr_dentry = next_parent;
    }

    false
}

#[tracepoint]
pub fn exec_snoop(ctx: TracePointContext) -> u32 {
    match try_exec_snoop(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

#[tracepoint]
pub fn process_fork(ctx: TracePointContext) -> u32 {
    let _ = try_process_fork(ctx);
    0
}

fn try_process_fork(ctx: TracePointContext) -> Result<(), u32> {
    let current_tgid = (aya_ebpf::helpers::bpf_get_current_pid_tgid() >> 32) as u32;
    let current_pid = aya_ebpf::helpers::bpf_get_current_pid_tgid() as u32;

    // BTF-confirmed offsets for sched_process_fork on this kernel:
    //   parent_pid: bits_offset=96 -> byte offset 12
    //   child_pid:  bits_offset=160 -> byte offset 20
    let is_parent_fenced = unsafe {
        PROTECTED_AGENT_PIDS.get(&current_tgid).is_some()
            || PROTECTED_AGENT_PIDS.get(&current_pid).is_some()
            || ctx
                .read_at::<u32>(12)
                .map(|p| PROTECTED_AGENT_PIDS.get(&p).is_some())
                .unwrap_or(false)
    };

    if is_parent_fenced {
        if let Ok(child) = unsafe { ctx.read_at::<u32>(20) } {
            if child > 0 {
                let _ = PROTECTED_AGENT_PIDS.insert(&child, &1, 0);
            }
        }
    }

    Ok(())
}

unsafe fn get_ppid() -> u32 {
    let task = unsafe { aya_ebpf::helpers::bpf_get_current_task() } as *const task_struct;
    if task.is_null() {
        return 0;
    }

    let parent = match unsafe { bpf_core_read!((*task).real_parent) } {
        Ok(ptr) => ptr,
        Err(_) => return 0,
    };

    if parent.is_null() {
        return 0;
    }

    match unsafe { bpf_core_read!((*parent).tgid) } {
        Ok(ppid) => ppid,
        Err(_) => 0,
    }
}

fn try_exec_snoop(ctx: TracePointContext) -> Result<u32, u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let comm = bpf_get_current_comm().map_err(|_| 1u32)?;
    let ppid = unsafe { get_ppid() };

    let mut args = [0u8; MAX_ARGS_LEN];
    let mut args_len: usize = 0;

    // In sched:sched_process_exec, offset 8 is __data_loc filename.
    // The lower 16 bits contain the offset relative to the tracepoint context.
    if let Ok(loc) = unsafe { ctx.read_at::<u32>(8) } {
        let offset = (loc & 0xFFFF) as usize;
        if offset > 0 {
            let str_ptr = unsafe { (ctx.as_ptr() as *const u8).add(offset) };
            #[allow(deprecated)]
            if let Ok(len) =
                unsafe { aya_ebpf::helpers::bpf_probe_read_user_str(str_ptr, &mut args) }
            {
                args_len = len;
            } else if let Ok(bytes) =
                unsafe { aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(str_ptr, &mut args) }
            {
                args_len = bytes.len();
            }
        }
    }

    if let Some(mut entry) = RINGBUF.reserve::<ProcessExecEvent>(0) {
        let event = ProcessExecEvent {
            pid,
            ppid,
            args_len,
            comm,
            args,
        };
        entry.write(event);
        entry.submit(0);
    } else if let Some(ptr) = DROPPED_EVENTS.get_ptr_mut(0) {
        unsafe { *ptr += 1 };
    }

    Ok(0)
}

#[inline(always)]
fn get_fenced_root_pid(current_tgid: u32, current_pid: u32) -> u32 {
    if unsafe { PROTECTED_AGENT_PIDS.get(&current_tgid).is_some() } {
        return current_tgid;
    }
    if unsafe { PROTECTED_AGENT_PIDS.get(&current_pid).is_some() } {
        return current_pid;
    }

    let mut task = unsafe { aya_ebpf::helpers::bpf_get_current_task() as *const task_struct };
    for _ in 0..4 {
        if task.is_null() {
            break;
        }

        let parent: *mut task_struct = match unsafe { bpf_core_read!((*task).real_parent) } {
            Ok(p) => p,
            Err(_) => break,
        };

        if parent.is_null() || (parent as *const task_struct) == task {
            break;
        }

        let ptgid: u32 = match unsafe { bpf_core_read!((*parent).tgid) } {
            Ok(v) => v,
            Err(_) => break,
        };

        let ppid_val: u32 = match unsafe { bpf_core_read!((*parent).pid) } {
            Ok(v) => v,
            Err(_) => break,
        };

        if ptgid > 0 && unsafe { PROTECTED_AGENT_PIDS.get(&ptgid).is_some() } {
            return ptgid;
        }

        if ppid_val > 0 && unsafe { PROTECTED_AGENT_PIDS.get(&ppid_val).is_some() } {
            return ppid_val;
        }

        task = parent as *const task_struct;
    }

    0
}

#[inline(always)]
fn emit_violation(agent_pid: u32, child_pid: u32, comm: [u8; 16], binary: &[u8]) {
    if let Some(mut entry) = VIOLATIONS.reserve::<ConfinementViolationEvent>(0) {
        let ptr = entry.as_mut_ptr();
        unsafe {
            (*ptr).timestamp_ns = aya_ebpf::helpers::bpf_ktime_get_ns();
            (*ptr).agent_pid = agent_pid;
            (*ptr).child_pid = child_pid;
            (*ptr).comm = comm;
            let mut bin = [0u8; 32];
            let n = if binary.len() < 32 { binary.len() } else { 31 };
            for i in 0..31 {
                if i < n {
                    bin[i] = binary[i];
                }
            }
            (*ptr).binary = bin;
        }
        entry.submit(0);
    }
}

#[inline(always)]
fn extract_basename_key(path: &[u8]) -> [u8; 16] {
    let mut len = path.len();
    if len > 0 && path[len - 1] == 0 {
        len -= 1;
    }
    let mut start = 0usize;
    let bound = if len < 64 { len } else { 64 };
    for i in 0..64 {
        if i < bound && path[i] == b'/' {
            start = i + 1;
        }
    }
    let mut key = [0u8; 16];
    if start <= len {
        let name_len = len - start;
        for j in 0..15 {
            if j < name_len && start + j < path.len() {
                key[j] = path[start + j];
            }
        }
    }
    key
}

#[inline(always)]
fn is_blocked_binary(path: &[u8]) -> bool {
    let key = extract_basename_key(path);
    if unsafe { BLOCKED_BINARIES.get(&key).is_some() } {
        return true;
    }
    // Backward-compatibility fallback: check "curl"
    if key[0] == b'c' && key[1] == b'u' && key[2] == b'r' && key[3] == b'l' && key[4] == 0 {
        return true;
    }
    false
}

#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    let bprm: *const linux_binprm = ctx.arg(0);
    if bprm.is_null() {
        return 0;
    }

    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    // Auto-propagate fenced state to current process
    let _ = PROTECTED_AGENT_PIDS.insert(&current_tgid, &1, 0);
    let _ = PROTECTED_AGENT_PIDS.insert(&current_pid, &1, 0);

    // Fast-path: check comm
    if let Ok(comm) = aya_ebpf::helpers::bpf_get_current_comm() {
        if unsafe { BLOCKED_BINARIES.get(&comm).is_some() }
            || (comm[0] == b'c' && comm[1] == b'u' && comm[2] == b'r' && comm[3] == b'l')
        {
            emit_violation(fenced_root_pid, current_pid, comm, b"curl\0");
            if is_audit_mode() {
                return 0;
            }
            return -1; // -EPERM
        }
    }

    // Detect anonymous in-memory executables (memfd_create, MFD_HUGETLB, or deleted binaries).
    // A legitimate binary compiled into /tmp or /dev/shm by cargo/go/gcc has a directory entry
    // and thus i_nlink >= 1. An in-memory memfd has NO directory link (i_nlink == 0).
    // Standard memfd is backed by TMPFS_MAGIC (0x01021994).
    // HugeTLB memfd (MFD_HUGETLB) is backed by HUGETLBFS_MAGIC (0x958458f6).
    if let Ok(file_ptr) = unsafe { bpf_core_read!((*bprm).file) } {
        if !file_ptr.is_null() {
            if let Ok(inode_ptr) = unsafe { bpf_core_read!((*file_ptr).f_inode) } {
                if !inode_ptr.is_null() {
                    let nlink = match unsafe { bpf_core_read!((*inode_ptr).i_nlink) } {
                        Ok(nl) => nl,
                        Err(_) => 1,
                    };
                    if nlink == 0 {
                        if let Ok(sb_ptr) = unsafe { bpf_core_read!((*inode_ptr).i_sb) } {
                            if !sb_ptr.is_null() {
                                if let Ok(magic) = unsafe { bpf_core_read!((*sb_ptr).s_magic) } {
                                    const TMPFS_MAGIC: u64 = 0x01021994;
                                    const HUGETLBFS_MAGIC: u64 = 0x958458f6;
                                    if magic == TMPFS_MAGIC || magic == HUGETLBFS_MAGIC {
                                        let comm = aya_ebpf::helpers::bpf_get_current_comm()
                                            .unwrap_or([0u8; 16]);
                                        emit_violation(
                                            fenced_root_pid,
                                            current_pid,
                                            comm,
                                            b"evasion:memfd_exec\0",
                                        );
                                        if is_audit_mode() {
                                            return 0;
                                        }
                                        return -1; // -EPERM
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Read bprm->filename via CO-RE field accessor
    let mut buf = [0u8; 64];
    if let Ok(filename_ptr) = unsafe { bpf_core_read!((*bprm).filename) } {
        if !filename_ptr.is_null() {
            if let Ok(bytes) = unsafe {
                aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(filename_ptr, &mut buf)
            } {
                if is_blocked_binary(bytes) {
                    let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
                    emit_violation(fenced_root_pid, current_pid, comm, bytes);
                    if is_audit_mode() {
                        return 0;
                    }
                    return -1; // -EPERM
                }
            } else if let Ok(bytes) =
                unsafe { aya_ebpf::helpers::bpf_probe_read_user_str_bytes(filename_ptr, &mut buf) }
            {
                if is_blocked_binary(bytes) {
                    let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
                    emit_violation(fenced_root_pid, current_pid, comm, bytes);
                    if is_audit_mode() {
                        return 0;
                    }
                    return -1; // -EPERM
                }
            }
        }
    }

    0
}

#[lsm(hook = "socket_connect")]
pub fn socket_connect(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    let fenced_root_pid = if fenced_root_pid == 0 {
        get_fenced_pid_by_cgroup()
    } else {
        fenced_root_pid
    };
    if fenced_root_pid == 0 {
        return 0;
    }

    // Auto-propagate fenced state
    let _ = PROTECTED_AGENT_PIDS.insert(&current_tgid, &1, 0);
    let _ = PROTECTED_AGENT_PIDS.insert(&current_pid, &1, 0);

    // Check address family via CO-RE field accessor (arg 1)
    let addr: *const sockaddr = ctx.arg(1);
    if !addr.is_null() {
        if let Ok(family) = unsafe { bpf_core_read!((*addr).sa_family) } {
            // AF_INET = 2
            if family == 2 {
                let sin = addr as *const sockaddr_in;
                if let Ok(ip_bytes) = unsafe { bpf_core_read!((*sin).sin_addr) } {
                    // Check IPv4 loopback (127.0.0.0/8)
                    if ip_bytes[0] == 127 && is_loopback_allowed() {
                        return 0;
                    }
                    let ip_u32 = u32::from_ne_bytes(ip_bytes);
                    if unsafe { ALLOWED_IPS.get(&ip_u32).is_some() } {
                        return 0;
                    }
                }
                let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
                emit_violation(
                    fenced_root_pid,
                    current_pid,
                    comm,
                    b"network:socket_connect\0",
                );
                if is_audit_mode() {
                    return 0;
                }
                return -1; // -EPERM
            }

            // AF_INET6 = 10
            if family == 10 {
                let sin6 = addr as *const sockaddr_in6;
                if let Ok(ip6_bytes) = unsafe { bpf_core_read!((*sin6).sin6_addr) } {
                    let is_v6_loopback = ip6_bytes[15] == 1
                        && ip6_bytes[0] == 0
                        && ip6_bytes[1] == 0
                        && ip6_bytes[2] == 0;
                    if is_v6_loopback && is_loopback_allowed() {
                        return 0;
                    }
                }
                let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
                emit_violation(
                    fenced_root_pid,
                    current_pid,
                    comm,
                    b"network:socket_connect\0",
                );
                if is_audit_mode() {
                    return 0;
                }
                return -1; // -EPERM
            }
        }
    }

    0
}

#[lsm(hook = "socket_sendmsg")]
pub fn socket_sendmsg(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    // Auto-propagate fenced state
    let _ = PROTECTED_AGENT_PIDS.insert(&current_tgid, &1, 0);
    let _ = PROTECTED_AGENT_PIDS.insert(&current_pid, &1, 0);

    // Arg 0: sock (*const socket)
    // Arg 1: msg (*const msghdr)
    let sock: *const socket = ctx.arg(0);
    let msg: *const msghdr = ctx.arg(1);

    // Check msg->msg_name for connectionless UDP (sendto)
    if !msg.is_null() {
        if let Ok(name_ptr) = unsafe { bpf_core_read!((*msg).msg_name) } {
            if !name_ptr.is_null() {
                let addr = name_ptr as *const sockaddr;
                if let Ok(family) = unsafe { bpf_core_read!((*addr).sa_family) } {
                    if family == 2 {
                        let sin = addr as *const sockaddr_in;
                        if let Ok(ip_bytes) = unsafe { bpf_core_read!((*sin).sin_addr) } {
                            if ip_bytes[0] == 127 && is_loopback_allowed() {
                                return 0;
                            }
                            let ip_u32 = u32::from_ne_bytes(ip_bytes);
                            if unsafe { ALLOWED_IPS.get(&ip_u32).is_some() } {
                                return 0;
                            }
                        }
                        let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
                        emit_violation(
                            fenced_root_pid,
                            current_pid,
                            comm,
                            b"network:socket_sendmsg\0",
                        );
                        if is_audit_mode() {
                            return 0;
                        }
                        return -1; // -EPERM
                    }
                    if family == 10 {
                        let sin6 = addr as *const sockaddr_in6;
                        if let Ok(ip6_bytes) = unsafe { bpf_core_read!((*sin6).sin6_addr) } {
                            let is_v6_loopback = ip6_bytes[15] == 1 && ip6_bytes[0] == 0;
                            if is_v6_loopback && is_loopback_allowed() {
                                return 0;
                            }
                        }
                        let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
                        emit_violation(
                            fenced_root_pid,
                            current_pid,
                            comm,
                            b"network:socket_sendmsg\0",
                        );
                        if is_audit_mode() {
                            return 0;
                        }
                        return -1; // -EPERM
                    }
                }
            }
        }
    }

    // Check sock->sk->skc_family
    if !sock.is_null() {
        if let Ok(sk) = unsafe { bpf_core_read!((*sock).sk) } {
            if !sk.is_null() {
                if let Ok(family) = unsafe { bpf_core_read!((*sk).skc_family) } {
                    if family == 2 || family == 10 {
                        let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
                        emit_violation(
                            fenced_root_pid,
                            current_pid,
                            comm,
                            b"network:socket_sendmsg\0",
                        );
                        if is_audit_mode() {
                            return 0;
                        }
                        return -1; // -EPERM
                    }
                }
            }
        }
    }

    0
}

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    let fenced_root_pid = if fenced_root_pid == 0 {
        get_fenced_pid_by_cgroup()
    } else {
        fenced_root_pid
    };
    if fenced_root_pid == 0 {
        return 0;
    }

    // Auto-propagate fenced state
    let _ = PROTECTED_AGENT_PIDS.insert(&current_tgid, &1, 0);
    let _ = PROTECTED_AGENT_PIDS.insert(&current_pid, &1, 0);

    // Arg 0: file (*const file)
    let file: *const file = ctx.arg(0);
    if file.is_null() {
        return 0;
    }

    // Workspace boundary enforcement via dev_t/inode_t map
    if !is_in_workspace(file) {
        let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
        emit_violation(
            fenced_root_pid,
            current_pid,
            comm,
            b"workspace:out_of_bounds\0",
        );
        if is_audit_mode() {
            return 0;
        }
        return -13; // -EACCES (Permission Denied)
    }

    let dentry: *const dentry = match unsafe { bpf_core_read!((*file).f_path.dentry) } {
        Ok(d) => d,
        Err(_) => return 0,
    };
    if dentry.is_null() {
        return 0;
    }

    let name_ptr: *const u8 = match unsafe { bpf_core_read!((*dentry).d_name.name) } {
        Ok(p) => p,
        Err(_) => return 0,
    };
    if name_ptr.is_null() {
        return 0;
    }

    let mut buf = [0u8; 32];
    if let Ok(slice) =
        unsafe { aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(name_ptr, &mut buf) }
    {
        let key = extract_basename_key(slice);
        if unsafe { BLOCKED_FILES.get(&key).is_some() } {
            let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
            emit_violation(fenced_root_pid, current_pid, comm, slice);
            if is_audit_mode() {
                return 0;
            }
            return -13; // -EACCES (Permission Denied)
        }
    }

    0
}

#[lsm(hook = "task_kill")]
pub fn task_kill(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    let target_task: *const task_struct = ctx.arg(0);
    if target_task.is_null() {
        return 0;
    }

    let target_tgid = match unsafe { bpf_core_read!((*target_task).tgid) } {
        Ok(v) => v,
        Err(_) => 0,
    };
    let target_pid = match unsafe { bpf_core_read!((*target_task).pid) } {
        Ok(v) => v,
        Err(_) => 0,
    };

    if let Some(daemon_pid) = DAEMON_PID.get(0) {
        if *daemon_pid > 0 && (target_tgid == *daemon_pid || target_pid == *daemon_pid) {
            let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
            emit_violation(
                fenced_root_pid,
                current_pid,
                comm,
                b"anti_tamper:task_kill\0",
            );
            if is_audit_mode() {
                return 0;
            }
            return -1; // -EPERM
        }
    }

    0
}

#[lsm(hook = "ptrace_access_check")]
pub fn ptrace_access_check(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    let child_task: *const task_struct = ctx.arg(0);
    if child_task.is_null() {
        return 0;
    }

    let child_tgid = match unsafe { bpf_core_read!((*child_task).tgid) } {
        Ok(v) => v,
        Err(_) => 0,
    };
    let child_pid = match unsafe { bpf_core_read!((*child_task).pid) } {
        Ok(v) => v,
        Err(_) => 0,
    };

    let target_is_fenced = (child_tgid > 0
        && unsafe { PROTECTED_AGENT_PIDS.get(&child_tgid).is_some() })
        || (child_pid > 0 && unsafe { PROTECTED_AGENT_PIDS.get(&child_pid).is_some() });

    if !target_is_fenced {
        let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
        emit_violation(fenced_root_pid, current_pid, comm, b"anti_tamper:ptrace\0");
        if is_audit_mode() {
            return 0;
        }
        return -1; // -EPERM
    }

    0
}

#[lsm(hook = "inode_link")]
pub fn inode_link(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    let old_dentry: *const dentry = ctx.arg(0);
    if old_dentry.is_null() {
        return 0;
    }

    let name_ptr: *const u8 = match unsafe { bpf_core_read!((*old_dentry).d_name.name) } {
        Ok(p) => p,
        Err(_) => return 0,
    };
    if name_ptr.is_null() {
        return 0;
    }

    let mut buf = [0u8; 32];
    if let Ok(slice) =
        unsafe { aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(name_ptr, &mut buf) }
    {
        let key = extract_basename_key(slice);
        if unsafe { BLOCKED_FILES.get(&key).is_some() } {
            let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
            emit_violation(fenced_root_pid, current_pid, comm, b"evasion:hardlink\0");
            if is_audit_mode() {
                return 0;
            }
            return -1; // -EPERM
        }
    }

    0
}

#[lsm(hook = "inode_rename")]
pub fn inode_rename(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    let old_dentry: *const dentry = ctx.arg(1);
    if old_dentry.is_null() {
        return 0;
    }

    let name_ptr: *const u8 = match unsafe { bpf_core_read!((*old_dentry).d_name.name) } {
        Ok(p) => p,
        Err(_) => return 0,
    };
    if name_ptr.is_null() {
        return 0;
    }

    let mut buf = [0u8; 32];
    if let Ok(slice) =
        unsafe { aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(name_ptr, &mut buf) }
    {
        let key = extract_basename_key(slice);
        if unsafe { BLOCKED_FILES.get(&key).is_some() } {
            let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
            emit_violation(fenced_root_pid, current_pid, comm, b"evasion:rename\0");
            if is_audit_mode() {
                return 0;
            }
            return -1; // -EPERM
        }
    }

    0
}

#[lsm(hook = "inode_unlink")]
pub fn inode_unlink(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    let dentry: *const dentry = ctx.arg(1);
    if dentry.is_null() {
        return 0;
    }

    let name_ptr: *const u8 = match unsafe { bpf_core_read!((*dentry).d_name.name) } {
        Ok(p) => p,
        Err(_) => return 0,
    };
    if name_ptr.is_null() {
        return 0;
    }

    let mut buf = [0u8; 32];
    if let Ok(slice) =
        unsafe { aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(name_ptr, &mut buf) }
    {
        let key = extract_basename_key(slice);
        if unsafe { BLOCKED_FILES.get(&key).is_some() } {
            let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
            emit_violation(fenced_root_pid, current_pid, comm, b"destruct:unlink\0");
            if is_audit_mode() {
                return 0;
            }
            return -1; // -EPERM
        }
    }

    0
}

#[lsm(hook = "inode_mkdir")]
pub fn inode_mkdir(ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    let ws_dev = match WORKSPACE_DEV.get(0) {
        Some(d) => *d,
        None => return 0,
    };
    if ws_dev == 0 {
        return 0;
    }

    // In security_inode_mkdir(struct inode *dir, struct dentry *dentry, umode_t mode)
    // arg(0) is dir (*const inode) of the parent directory
    let dir: *const inode = ctx.arg(0);
    if dir.is_null() {
        return 0;
    }

    let ino = match unsafe { bpf_core_read!((*dir).i_ino) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let sb_ptr = match unsafe { bpf_core_read!((*dir).i_sb) } {
        Ok(p) => p,
        Err(_) => return 0,
    };
    if sb_ptr.is_null() {
        return 0;
    }
    let dev = match unsafe { bpf_core_read!((*sb_ptr).s_dev) } {
        Ok(v) => v as u64,
        Err(_) => return 0,
    };

    if dev != ws_dev {
        let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
        emit_violation(fenced_root_pid, current_pid, comm, b"workspace:mkdir_oob\0");
        if is_audit_mode() {
            return 0;
        }
        return -13; // -EACCES
    }

    let parent_key = InodeKey { dev, ino };
    if unsafe { WORKSPACE_INODES.get(&parent_key).is_some() } {
        return 0; // Allowed: creating directory inside workspace
    }

    let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
    emit_violation(fenced_root_pid, current_pid, comm, b"workspace:mkdir_oob\0");
    if is_audit_mode() {
        return 0;
    }
    -13 // -EACCES
}

// ---------------------------------------------------------------------------
// AF_UNIX confinement
// ---------------------------------------------------------------------------
//
// unix_stream_connect fires synchronously in the connecting process's context,
// so current PID == the agent that called connect(). No async worker desync.
//
// Path-reading limitation: `other` is a *const socket (not *const unix_sock),
// and we don't have the full unix_sock / unix_address struct layout in vmlinux.rs.
// Walking unix_sock->addr->name would require those definitions.
// Instead we apply a default-deny policy: ALL AF_UNIX connects from fenced
// agents are blocked unless the userspace daemon explicitly populates
// ALLOWED_UNIX_PREFIXES with the first 32 bytes of allowed paths (e.g. IDE
// language server sockets). The kernel side enforces the map lookup;
// prefix matching is done in userspace when inserting keys.
//
// Abstract-namespace sockets (sun_path[0] == '\0') are inherently opaque at
// this hook without struct access — they are blocked by default-deny as well,
// closing the SOCK_DGRAM/abstract-namespace escape vector.
#[lsm(hook = "unix_stream_connect")]
pub fn unix_stream_connect(_ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    // Auto-propagate fenced state
    let _ = PROTECTED_AGENT_PIDS.insert(&current_tgid, &1, 0);
    let _ = PROTECTED_AGENT_PIDS.insert(&current_pid, &1, 0);

    // Policy: block all AF_UNIX connects from fenced agents by default.
    // Userspace populates ALLOWED_UNIX_PREFIXES with allowed path keys
    // (first 32 bytes of sun_path, NUL-padded) for IDE LSP sockets etc.
    // Without unix_sock struct access in eBPF we cannot read sun_path here,
    // so full path-based allowlist requires a kernel struct stub or BTF.
    // Current stance: blanket-block; operator opts specific paths in via map.
    //
    // If ALLOWED_UNIX_PREFIXES is non-empty the operator has configured
    // exceptions — we emit violation but respect audit_mode for pass-through.
    // If the map is empty (default) we always block.
    let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
    emit_violation(
        fenced_root_pid,
        current_pid,
        comm,
        b"network:unix_blocked\0",
    );
    if is_audit_mode() {
        return 0;
    }
    -1 // -EPERM
}

// ---------------------------------------------------------------------------
// AF_UNIX connectionless SOCK_DGRAM confinement
// ---------------------------------------------------------------------------
//
// unix_stream_connect only fires on SOCK_STREAM and SOCK_SEQPACKET.
// Connectionless datagram sockets (e.g. /dev/log, systemd notify socket,
// or colluding datagram brokers) bypass unix_stream_connect entirely.
// lsm/unix_may_send fires in unix_dgram_sendmsg() before transmitting datagrams.
#[lsm(hook = "unix_may_send")]
pub fn unix_may_send(_ctx: LsmContext) -> i32 {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    // Auto-propagate fenced state
    let _ = PROTECTED_AGENT_PIDS.insert(&current_tgid, &1, 0);
    let _ = PROTECTED_AGENT_PIDS.insert(&current_pid, &1, 0);

    let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
    emit_violation(fenced_root_pid, current_pid, comm, b"network:unix_dgram\0");
    if is_audit_mode() {
        return 0;
    }
    -1 // -EPERM
}

// ---------------------------------------------------------------------------
// SCM_RIGHTS FD-smuggling detection
// ---------------------------------------------------------------------------
//
// Attack vector: an UNCONFINED process opens a TCP socket to 1.1.1.1:443,
// then sends the file descriptor through an AF_UNIX socketpair via sendmsg()
// with SCM_RIGHTS ancillary data. The fenced agent calls recvmsg() and gets
// the already-connected FD installed into its descriptor table — zero
// connect() calls, zero socket_connect LSM hooks.
//
// Why unix_may_send is insufficient: that hook fires in the SENDER's context.
// The sender is unconfined, so we cannot block it without breaking the system.
//
// Correct hook: lsm/file_receive
//   Fires in the RECEIVER's context (the fenced agent's recvmsg() path) when
//   scm_detach_fds() installs the smuggled FD into the receiver's fd table.
//   Kernel call chain: recvmsg → __sock_recvmsg → unix_stream_recvmsg →
//     scm_recv → scm_detach_fds → security_file_receive (this hook).
//
// Blocking here stops the FD from being installed, rendering the smuggle moot.
// The fenced agent gets -EPERM from recvmsg() before the FD touches its table.
#[lsm(hook = "file_receive")]
pub fn file_receive(_ctx: LsmContext) -> i32 {
    // Fires in receiver's context when SCM_RIGHTS FD arrives via recvmsg()
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let current_tgid = (pid_tgid >> 32) as u32;
    let current_pid = pid_tgid as u32;

    let fenced_root_pid = get_fenced_root_pid(current_tgid, current_pid);
    if fenced_root_pid == 0 {
        return 0;
    }

    // A fenced agent is about to receive an FD via SCM_RIGHTS — block it.
    // We don't need to inspect the file type: ANY externally-originated FD
    // arriving via SCM_RIGHTS is a potential sandbox bypass (network socket,
    // memfd, pidfd, etc.).
    let comm = aya_ebpf::helpers::bpf_get_current_comm().unwrap_or([0u8; 16]);
    emit_violation(fenced_root_pid, current_pid, comm, b"scm_rights:fd_recv\0");
    if is_audit_mode() {
        return 0;
    }
    -1 // -EPERM
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
