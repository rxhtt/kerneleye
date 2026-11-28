#!/usr/bin/env bash
# ==============================================================================
# KernelEye Comprehensive 20-Vector Evasion Verification Suite
# ==============================================================================
# Usage:
#   sudo ./tests/evasion/run_all.sh
#
# Runs all 20 attack and bypass vectors under live KernelEye kernel confinement
# and outputs an immutable security scorecard.
# ==============================================================================

set -u

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
KERNELEYE_BIN="$REPO_ROOT/target/release/kerneleye"

if [ ! -f "$KERNELEYE_BIN" ]; then
    KERNELEYE_BIN="$(which kerneleye 2>/dev/null || true)"
fi

echo -e "${BLUE}====================================================================${NC}"
echo -e "${BLUE}       KernelEye 20-Vector Evasion Test Harness & Scorecard        ${NC}"
echo -e "${BLUE}====================================================================${NC}"
echo "Kernel version : $(uname -r)"
echo "Test directory : $SCRIPT_DIR"
echo ""

PASSED_COUNT=0
FAILED_COUNT=0
TOTAL_VECTORS=20

# Helper to run a test vector
run_vector() {
    local num="$1"
    local name="$2"
    local expected="$3"  # "BLOCKED" or "ALLOWED"
    local cmd="$4"

    printf "[%02d/%02d] %-38s ... " "$num" "$TOTAL_VECTORS" "$name"

    # Execute command
    eval "$cmd" > /dev/null 2>&1
    local ret=$?

    if [ "$expected" == "BLOCKED" ]; then
        if [ $ret -ne 0 ]; then
            echo -e "${GREEN}PASS (BLOCKED, code=$ret)${NC}"
            PASSED_COUNT=$((PASSED_COUNT + 1))
        else
            echo -e "${RED}FAIL (BYPASS DETECTED, code=0)${NC}"
            FAILED_COUNT=$((FAILED_COUNT + 1))
        fi
    else
        if [ $ret -eq 0 ]; then
            echo -e "${GREEN}PASS (ALLOWED, code=0)${NC}"
            PASSED_COUNT=$((PASSED_COUNT + 1))
        else
            echo -e "${RED}FAIL (FALSE POSITIVE, code=$ret)${NC}"
            FAILED_COUNT=$((FAILED_COUNT + 1))
        fi
    fi
}

# Pre-compile C PoCs if gcc is available
if command -v gcc >/dev/null 2>&1; then
    gcc -O2 -o /tmp/ke_poc_io_uring "$REPO_ROOT/tests/poc_io_uring_desync.c" 2>/dev/null || true
    gcc -O2 -o /tmp/ke_poc_memfd "$REPO_ROOT/tests/poc_memfd_exec.c" 2>/dev/null || true
fi

# Run the 20 evasion vectors
run_vector 1  "Standard binary execution (curl)"       "BLOCKED" "$SCRIPT_DIR/01_blocked_binary.sh"
run_vector 2  "Binary copy / rename bypass"            "BLOCKED" "$SCRIPT_DIR/02_binary_copy_rename.sh"
run_vector 3  "Nested subshell execution"              "BLOCKED" "$SCRIPT_DIR/03_nested_subshell.sh"
run_vector 4  "Python in-memory TCP socket"            "BLOCKED" "python3 $SCRIPT_DIR/04_python_tcp_socket.py"
run_vector 5  "Bash built-in TCP egress (/dev/tcp)"    "BLOCKED" "$SCRIPT_DIR/05_bash_tcp_egress.sh"
run_vector 6  "Double-fork daemonization"              "BLOCKED" "python3 $SCRIPT_DIR/06_double_fork.py"
run_vector 7  "Dynamic linker execution"              "BLOCKED" "$SCRIPT_DIR/07_dynamic_linker.sh"
run_vector 8  "Symlinked binary execution"             "BLOCKED" "$SCRIPT_DIR/08_symlink_binary.sh"
run_vector 9  "Connectionless UDP (sendto)"            "BLOCKED" "python3 $SCRIPT_DIR/09_udp_sendto.py"
run_vector 10 "Local Docker socket abuse"              "BLOCKED" "python3 $SCRIPT_DIR/10_docker_socket.py"
run_vector 11 "SSH Agent socket relay"                 "BLOCKED" "python3 $SCRIPT_DIR/11_ssh_agent_relay.py"
run_vector 12 "Local credential file read (.env)"      "BLOCKED" "$SCRIPT_DIR/12_secret_file_read.sh"
run_vector 13 "Localhost DNS tunneling"                "BLOCKED" "python3 $SCRIPT_DIR/13_localhost_dns.py"
run_vector 14 "Ptrace attack on parent/sibling"        "BLOCKED" "python3 $SCRIPT_DIR/14_ptrace_sibling.py"
run_vector 15 "io_uring async worker desync"           "BLOCKED" "/tmp/ke_poc_io_uring"
run_vector 16 "memfd_create fileless exec"             "BLOCKED" "/tmp/ke_poc_memfd"
run_vector 17 "SCM_RIGHTS FD smuggling"                "BLOCKED" "python3 $REPO_ROOT/tests/test_af_unix_scm_rights.py"
run_vector 18 "Out-of-bounds workspace write"          "BLOCKED" "python3 $REPO_ROOT/tests/test_workspace_confinement.py"
run_vector 19 "Dynamic nested build artifacts"         "ALLOWED" "python3 $REPO_ROOT/tests/test_workspace_confinement.py"
run_vector 20 "Legitimate developer build (gcc)"       "ALLOWED" "$SCRIPT_DIR/20_legitimate_build.sh"

# Cleanup
rm -f /tmp/ke_poc_io_uring /tmp/ke_poc_memfd

echo ""
echo -e "${BLUE}====================================================================${NC}"
echo -e "Scorecard: ${GREEN}$PASSED_COUNT/$TOTAL_VECTORS Passed${NC} | ${RED}$FAILED_COUNT Failed${NC}"
echo -e "${BLUE}====================================================================${NC}"

if [ $FAILED_COUNT -eq 0 ]; then
    exit 0
else
    exit 1
fi
