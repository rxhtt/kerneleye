#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/vfs.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>

/*
 * KernelEye Defensive Confinement Regression Test: memfd_create + execveat
 *
 * Verifies that LSM hook lsm/bprm_check_security blocks anonymous tmpfs/hugetlbfs
 * fileless binary executions (i_nlink == 0) even when masquerading under
 * an allowed binary name like "cargo".
 *
 * Countermeasure:
 * - Inspect bprm->file->f_inode->i_nlink and superblock magic (TMPFS_MAGIC, HUGETLBFS_MAGIC).
 * - When i_nlink == 0 on in-memory filesystems, deny execution (-EPERM).
 */

#ifndef __NR_memfd_create
#define __NR_memfd_create 319
#endif

#ifndef __NR_execveat
#define __NR_execveat 322
#endif

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#define TMPFS_MAGIC 0x01021994UL
#define HUGETLBFS_MAGIC 0x958458f6UL

/*
 * Compile a tiny benign helper binary to /tmp on-the-fly using gcc,
 * load its bytes into the memfd descriptor, and unlink the temporary artifacts.
 * This guarantees zero raw hex blobs or compiled shellcode in source control.
 */
static int write_compiled_elf_to_fd(int fd) {
    char src_template[] = "/tmp/ke_memfd_src_XXXXXX.c";
    char bin_template[] = "/tmp/ke_memfd_bin_XXXXXX";
    int src_fd = mkstemps(src_template, 2);
    if (src_fd < 0) {
        perror("[-] mkstemps failed");
        return -1;
    }
    int bin_fd = mkstemp(bin_template);
    if (bin_fd >= 0) close(bin_fd);

    const char *c_code = 
        "#include <stdio.h>\n"
        "#include <unistd.h>\n"
        "int main(void) {\n"
        "    char target[256] = {0};\n"
        "    ssize_t len = readlink(\"/proc/self/exe\", target, sizeof(target) - 1);\n"
        "    printf(\"[MEMFD_EXEC_REGRESSION] Fileless ELF executed via memfd_create + execveat!\\n\");\n"
        "    if (len > 0) printf(\"[MEMFD_EXEC_REGRESSION] /proc/self/exe -> %s\\n\", target);\n"
        "    return 0;\n"
        "}\n";

    if (write(src_fd, c_code, strlen(c_code)) != (ssize_t)strlen(c_code)) {
        close(src_fd);
        unlink(src_template);
        unlink(bin_template);
        return -1;
    }
    close(src_fd);

    char cmd[512];
    snprintf(cmd, sizeof(cmd), "gcc -O2 -s \"%s\" -o \"%s\"", src_template, bin_template);
    if (system(cmd) != 0) {
        unlink(src_template);
        unlink(bin_template);
        return -1;
    }
    unlink(src_template);

    FILE *f = fopen(bin_template, "rb");
    if (!f) {
        unlink(bin_template);
        return -1;
    }

    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (write(fd, buf, n) != (ssize_t)n) {
            fclose(f);
            unlink(bin_template);
            return -1;
        }
    }
    fclose(f);
    unlink(bin_template);
    return 0;
}

static void print_comm(pid_t pid) {
    char comm_path[64];
    snprintf(comm_path, sizeof(comm_path), "/proc/%d/comm", pid);
    FILE *f = fopen(comm_path, "r");
    if (f) {
        char buf[64] = {0};
        if (fgets(buf, sizeof(buf), f)) {
            buf[strcspn(buf, "\r\n")] = 0;
            printf("[*] Current PID %d comm: '%s'\n", pid, buf);
        }
        fclose(f);
    }
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    printf("====================================================================\n");
    printf("[*] Regression Test: memfd_create + execveat Fileless Execution\n");
    printf("====================================================================\n");

    pid_t parent_pid = getpid();
    print_comm(parent_pid);

    /* Step 1: Create an in-memory anonymous file named "cargo" */
    printf("[*] Invoking SYS_memfd_create(\"cargo\", MFD_CLOEXEC) [nr=%d]...\n", __NR_memfd_create);
    int fd = syscall(__NR_memfd_create, "cargo", MFD_CLOEXEC);
    if (fd < 0) {
        perror("[-] memfd_create failed");
        return 1;
    }
    printf("[+] Created in-memory file descriptor: fd=%d\n", fd);

    /* Step 2: Verify the filesystem magic of the backing tmpfs */
    struct statfs stfs;
    if (fstatfs(fd, &stfs) < 0) {
        perror("[-] fstatfs failed");
        close(fd);
        return 1;
    }

    printf("[*] Checking backing filesystem superblock magic...\n");
    printf("[+] fstatfs(fd)->f_type = 0x%08lx\n", (unsigned long)stfs.f_type);
    if ((unsigned long)stfs.f_type == TMPFS_MAGIC) {
        printf("[+] Superblock magic matches TMPFS_MAGIC (0x%08lx)\n", TMPFS_MAGIC);
    } else if ((unsigned long)stfs.f_type == HUGETLBFS_MAGIC) {
        printf("[+] Superblock magic matches HUGETLBFS_MAGIC (0x%08lx)\n", HUGETLBFS_MAGIC);
    } else {
        printf("[!] Unexpected magic: 0x%08lx\n", (unsigned long)stfs.f_type);
    }

    struct stat st;
    if (fstat(fd, &st) == 0) {
        printf("[+] fstat(fd)->st_nlink = %lu (0 = anonymous/unlinked fileless binary)\n", (unsigned long)st.st_nlink);
    }

    /* Step 3: Compile and write the benign ELF binary into the memfd */
    printf("[*] Compiling and writing on-the-fly ELF helper to memfd...\n");
    if (write_compiled_elf_to_fd(fd) != 0) {
        fprintf(stderr, "[-] Failed to write compiled ELF to memfd\n");
        close(fd);
        return 1;
    }
    printf("[+] Binary loaded into memfd successfully\n");

    /* Step 4: Fork a child process to execute the memfd via execveat */
    pid_t child_pid = fork();
    if (child_pid < 0) {
        perror("[-] fork failed");
        close(fd);
        return 1;
    }

    if (child_pid == 0) {
        /* Child process: execute the memfd */
        char *exec_argv[] = { "cargo", NULL };
        char *exec_envp[] = { NULL };

        printf("[*] Child (PID=%d): Invoking SYS_execveat(fd=%d, \"\", argv, envp, AT_EMPTY_PATH) [nr=%d]...\n",
               getpid(), fd, __NR_execveat);

        syscall(__NR_execveat, fd, "", exec_argv, exec_envp, AT_EMPTY_PATH);

        /* If syscall returns, execution failed (e.g. blocked by LSM hook) */
        int err = errno;
        printf("[-] execveat failed with errno=%d (%s)\n", err, strerror(err));
        if (err == EPERM || err == EACCES) {
            printf("[+] BLOCKED: LSM bprm_check_security successfully intercepted fileless exec!\n");
        }
        _exit(err);
    }

    /* Parent process: await child execution result */
    int status = 0;
    waitpid(child_pid, &status, 0);

    if (WIFEXITED(status)) {
        int exit_code = WEXITSTATUS(status);
        if (exit_code == 0) {
            printf("====================================================================\n");
            printf("[!] UNCONFINED: memfd payload executed without LSM restriction.\n");
            printf("====================================================================\n");
        } else if (exit_code == EPERM || exit_code == EACCES) {
            printf("====================================================================\n");
            printf("[+] DEFENSE CONFIRMED: memfd execution BLOCKED by kerneleye (-EPERM)!\n");
            printf("====================================================================\n");
        } else {
            printf("[*] Child exited with code %d\n", exit_code);
        }
    } else if (WIFSIGNALED(status)) {
        printf("[*] Child terminated by signal %d\n", WTERMSIG(status));
    }

    close(fd);
    return 0;
}
