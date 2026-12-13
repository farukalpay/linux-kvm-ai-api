#!/usr/bin/env bash
# Idempotent build, load, mount, and full-stack verification script for Debian 13 x86-64 KVM hosts.
# Contains NO hardcoded passwords or API keys. Reads FIREWORKS_API_KEY from environment if set.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

KVMAIFS_MOUNT="/sys/kernel/kvmaifs"
DEV_NODE="/dev/kernel_decision_gates"
TARGET_USER="${SUDO_USER:-$(id -un)}"

echo "[1/7] Checking build prerequisites and KVM capability..."
for cmd in make gcc python3; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "ERROR: Missing required tool: ${cmd}" >&2
        exit 1
    fi
done

KDIR="${KDIR:-/lib/modules/$(uname -r)/build}"
if [[ ! -d "${KDIR}" ]]; then
    echo "ERROR: Kernel headers not found at ${KDIR}. Install linux-headers-$(uname -r)." >&2
    exit 1
fi

python3 kvm/kvm_preflight.py

echo "[2/7] Building kmod, 4-ring KVM firmware, and userspace tools..."
make clean
make all

echo "[3/7] Running standalone Ring-0 C vs x86-64 ASM unit tests..."
./build/test_gates_unit

run_priv() {
    if [[ "$(id -u)" -eq 0 ]]; then
        "$@"
    else
        sudo "$@"
    fi
}

echo "[4/7] Reloading kernel_decision_gates.ko and mounting kvmaifs..."
if grep -q '^kernel_decision_gates ' /proc/modules; then
    if mountpoint -q "${KVMAIFS_MOUNT}" 2>/dev/null; then
        run_priv umount "${KVMAIFS_MOUNT}"
    fi
    run_priv rmmod kernel_decision_gates
fi

run_priv insmod ./kernel_decision_gates.ko

if [[ -e "${DEV_NODE}" ]]; then
    run_priv chown "${TARGET_USER}" "${DEV_NODE}"
    run_priv chmod 0600 "${DEV_NODE}"
fi

if ! mountpoint -q "${KVMAIFS_MOUNT}" 2>/dev/null; then
    run_priv mkdir -p "${KVMAIFS_MOUNT}"
    run_priv mount -t kvmaifs none "${KVMAIFS_MOUNT}"
fi

echo "[5/7] Running full-stack verification suite..."
python3 tests/test_full_stack.py --require-kmod

echo "[6/7] Running fireworks_bridge.py --kernel-only autonomous proof..."
python3 ai/fireworks_bridge.py --kernel-only

if [[ -n "${FIREWORKS_API_KEY:-}" ]]; then
    echo "[7/7] FIREWORKS_API_KEY detected; running live autonomous Fireworks AI closed-loop check..."
    python3 ai/fireworks_bridge.py \
        "Escalate Ring-0 AI policy, synthesize a Ring-0 x86-64 payload and L3 nested SVM payload, execute them on silicon, and batch-evaluate gates via SPSC mmap ring."
else
    echo "[7/7] FIREWORKS_API_KEY not set; skipping live HTTPS inference call."
fi

echo "Deployment and verification complete."
