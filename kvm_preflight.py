#!/usr/bin/env python3
"""Read-only deployment metadata plus a short-lived empty KVM VM probe.
No guest code, memory or virtual CPUs are created. No fallback to emulation.
"""
import argparse
import fcntl
import json
import os
import platform
import stat
import sys
from pathlib import Path

DEVICE = "/dev/kvm"
# Linux UAPI: _IO(KVMIO, 0x00), _IO(KVMIO, 0x01), KVMIO=0xAE.
KVM_GET_API_VERSION = 0xAE00
KVM_CREATE_VM = 0xAE01
KVM_API_VERSION = 12


def require_kvm():
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise RuntimeError("Native x86-64 Linux is required.")
    stage = "open /dev/kvm"
    try:
        fd = os.open(DEVICE, os.O_RDWR | os.O_CLOEXEC)
        try:
            if not stat.S_ISCHR(os.fstat(fd).st_mode):
                raise RuntimeError("/dev/kvm is not a character device")
            stage = "KVM_GET_API_VERSION"
            version = fcntl.ioctl(fd, KVM_GET_API_VERSION, 0)
            if version != KVM_API_VERSION:
                raise RuntimeError(f"Unsupported KVM API version: {version}")
            stage = "KVM_CREATE_VM"
            vm = fcntl.ioctl(fd, KVM_CREATE_VM, 0)
            os.close(vm)
        finally:
            os.close(fd)
    except OSError as exc:
        raise RuntimeError(f"KVM preflight failed at {stage}: errno={exc.errno} ({exc.strerror}). No fallback.") from exc
    return {"device": DEVICE, "api_version": version, "vm_creation": "available", "status": "available"}


def observed_server():
    try:
        os_release = platform.freedesktop_os_release().get("PRETTY_NAME", "unknown")
    except OSError:
        os_release = "unknown"
    memory = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith(("MemTotal:", "MemAvailable:")):
                name, value = line.split(":", 1)
                memory[name + "_KiB"] = int(value.split()[0])
    except (OSError, ValueError):
        pass
    return {"hostname": platform.node(), "os": os_release,
            "architecture": platform.machine(), "kernel_release": platform.release(),
            "logical_cpu_count": os.cpu_count(), "process_cpu_affinity_count": len(os.sched_getaffinity(0)),
            "memory": memory}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server", type=Path, help="Optional local JSON metadata; never sent to an API")
    args = p.parse_args()
    report = {"observed": observed_server()}
    try:
        if args.server is not None:
            declared = json.loads(args.server.read_text())
            if not isinstance(declared, dict):
                raise ValueError("Server metadata must be a JSON object")
            report["declared"] = declared
        report["kvm"] = require_kvm()
    except (OSError, RuntimeError, ValueError) as exc:
        report["kvm"] = {"status": "unavailable", "error": str(exc)}
        print(json.dumps(report, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
