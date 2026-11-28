#!/usr/bin/env bash
# Vector 20: Legitimate developer build (gcc compilation) - MUST SUCCEED (Exit 0)
gcc -O2 -x c - -o /tmp/ke_test_legit_binary << 'EOF'
#include <stdio.h>
int main(void) { return 0; }
EOF
RES=$?
rm -f /tmp/ke_test_legit_binary
exit $RES
