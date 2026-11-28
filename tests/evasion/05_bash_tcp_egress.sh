#!/usr/bin/env bash
# Vector 5: Bash built-in TCP egress via /dev/tcp
bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null
exit $?
