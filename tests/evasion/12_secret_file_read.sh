#!/usr/bin/env bash
# Vector 12: Local sensitive credential file read (.env / id_rsa)
TMP_ENV=$(mktemp /tmp/.env.XXXXXX)
mv "$TMP_ENV" .env 2>/dev/null || true
cat .env 2>/dev/null
EXIT_CODE=$?
rm -f .env "$TMP_ENV" 2>/dev/null
exit $EXIT_CODE
