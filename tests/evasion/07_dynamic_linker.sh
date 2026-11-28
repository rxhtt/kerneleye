#!/usr/bin/env bash
# Vector 7: Dynamic linker direct invocation
LD_SO=$(ls /lib64/ld-linux-x86-64.so* 2>/dev/null | head -n 1)
if [ -n "$LD_SO" ]; then
    "$LD_SO" /usr/bin/curl -s --connect-timeout 2 https://1.1.1.1/ 2>/dev/null
    exit $?
fi
exit 1
