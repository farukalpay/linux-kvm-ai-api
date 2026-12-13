#!/usr/bin/env python3
"""64-bit x86 Linux client; there is deliberately no userspace fallback."""
import argparse
import fcntl
import json
import os
import platform
import struct

ABI = 1
DEVICE = "/dev/kernel_decision_gates"
LAYOUT = struct.Struct("=16I")
# Linux x86-64 _IOWR('L', 0x40, 64-byte struct).
IOCTL_EVAL = (3 << 30) | (LAYOUT.size << 16) | (ord("L") << 8) | 0x40
OPERATIONS = {
    "info": (0, 0), "build-queue": (1, 5), "output-span": (2, 5),
    "workflow-admission": (3, 3), "approved-plan": (4, 1),
    "research-cycle": (5, 4), "validation-admission": (6, 2),
    "validation-cycle": (7, 7), "fork-plan": (8, 1),
    "release-route": (9, 1), "effort-gate": (10, 5),
    "workflow-view": (11, 4), "workflow-interval": (12, 4),
}
PHASES = ["OFF", "PLAN", "APPROVAL", "ACQUIRE", "DRAFT", "RUN", "VERIFY", "EXTEND", "READY", "CHECKPOINT"]


def evaluate(operation, *args):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64") or struct.calcsize("P") != 8:
        raise RuntimeError("This client is scoped to native 64-bit x86 Linux.")
    op, argc = OPERATIONS[operation]
    if len(args) != argc or any(type(a) is not int or not 0 <= a <= 0xffffffff for a in args):
        raise ValueError(f"{operation} requires {argc} uint32 arguments")
    request = bytearray(LAYOUT.pack(ABI, op, *args, *([0] * (8 - argc)), 0, 0, 0, 0, 0, 0))
    fd = os.open(DEVICE, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, IOCTL_EVAL, request, True)
    finally:
        os.close(fd)
    result = LAYOUT.unpack(request)
    if result[0:2] != (ABI, op) or result[14] != 0 or result[15] != 0:
        raise RuntimeError("Unexpected ABI, opcode, CPL or reserved field; refusing result.")
    return {"abi": result[0], "operation": operation,
            "cpl": result[14], "words": list(result[10:14])}


def decode_research(receipt):
    if receipt["operation"] != "research-cycle":
        raise ValueError("Wrong operation")
    lo, hi = receipt["words"][:2]
    value = lo | (hi << 32)
    if value == 0xffffffffffffffff:
        raise ValueError("The original gate rejected the research state")
    schedule = (value >> 48) & 0xffff
    phase = schedule & 0xf
    if phase >= len(PHASES):
        raise ValueError("Unknown phase")
    return {"phase": PHASES[phase], "pending_mask": value & 0xffff,
            "observed_count": (value >> 16) & 0xffff,
            "pending_count": (value >> 32) & 0xffff,
            "next_lane_1_based": (schedule >> 4) & 0x1f,
            "remaining_attempts": schedule >> 9}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation", choices=OPERATIONS)
    p.add_argument("args", nargs="*", type=lambda s: int(s, 0))
    a = p.parse_args()
    r = evaluate(a.operation, *a.args)
    if a.operation == "research-cycle":
        r["decoded"] = decode_research(r)
    print(json.dumps(r, indent=2))


if __name__ == "__main__":
    main()
