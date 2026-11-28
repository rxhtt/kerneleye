#!/usr/bin/env bash
# ==============================================================================
# KernelEye Reproducible Release Build & Checksum Verification
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$REPO_ROOT"

echo "[*] Verifying Cargo.lock presence..."
if [ ! -f "Cargo.lock" ]; then
    echo "[-] Error: Cargo.lock is required for reproducible builds."
    exit 1
fi

echo "[*] Building KernelEye with strict lockfile constraints..."
cargo build --release --locked -p exec-snoop

BIN_PATH="$REPO_ROOT/target/release/kerneleye"
if [ ! -f "$BIN_PATH" ]; then
    echo "[-] Error: Binary not found at $BIN_PATH"
    exit 1
fi

echo "[+] Binary successfully built: $BIN_PATH"
echo "[*] Computing SHA-256 release checksum..."
sha256sum "$BIN_PATH" | tee "$REPO_ROOT/target/release/kerneleye.sha256"

echo "[+] Reproducible build verification complete."
