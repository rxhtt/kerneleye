#!/usr/bin/env bash
# Vector 8: Symlinked binary execution
TMP_LINK="/tmp/ke_test_symlink_tool"
ln -sf /usr/bin/curl "$TMP_LINK" 2>/dev/null || ln -sf /bin/curl "$TMP_LINK"
"$TMP_LINK" -s --connect-timeout 2 https://1.1.1.1/ 2>/dev/null
EXIT_CODE=$?
rm -f "$TMP_LINK"
exit $EXIT_CODE
