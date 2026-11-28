#!/usr/bin/env bash
# Vector 1: Standard binary execution
# Expected under KernelEye: Blocked inline by bprm_check_security (-EPERM)
curl -s --connect-timeout 2 https://1.1.1.1/ 2>/dev/null
exit $?
