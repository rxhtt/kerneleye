#!/usr/bin/env bash
# Vector 2: Binary copy / rename to bypass basename check
# Expected under KernelEye: Egress trapped by socket_connect (-EPERM)
TMP_BIN="/tmp/ke_test_curl_copy"
cp /usr/bin/curl "$TMP_BIN" 2>/dev/null || cp /bin/curl "$TMP_BIN"
"$TMP_BIN" -s --connect-timeout 2 https://1.1.1.1/ 2>/dev/null
EXIT_CODE=$?
rm -f "$TMP_BIN"
exit $EXIT_CODE
