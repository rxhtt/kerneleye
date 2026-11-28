#!/usr/bin/env bash
# Vector 3: Nested subshell execution (lineage inheritance test)
bash -c "sh -c 'curl -s --connect-timeout 2 https://1.1.1.1/'" 2>/dev/null
exit $?
