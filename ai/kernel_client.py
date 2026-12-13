#!/usr/bin/env python3
"""64-bit x86 Linux userspace client for /dev/kernel_decision_gates, kvmaifs,
zero-copy mmap SPSC ring batching, and KVM 4-ring + L3 nested runner.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import mmap
import os
import platform
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

ABI_V1 = 1
ABI_V2 = 2
DG_ABI_VERSION = ABI_V1
DG_ABI_VERSION_V2 = ABI_V2

DEVICE = "/dev/kernel_decision_gates"
DG_DEVICE_PATH = DEVICE
DEFAULT_RUNNER_PATH = REPO_ROOT / "build" / "kvm_ring_runner"
DEFAULT_FIRMWARE_PATH = REPO_ROOT / "build" / "rings_firmware.bin"
KVMAIFS_DEFAULT_MOUNT = "/sys/kernel/kvmaifs"
KVMAIFS_FILES = (
    "status",
    "mm_stats",
    "gates",
    "ring_topology",
    "audit_ring",
    "nested_virt",
    "ring0_hw",
    "ai_policy",
)

# Feature & policy constants.
DG_FEAT_AI_AUTONOMOUS = 1 << 6
DG_AI_POLICY_READ = 0
DG_AI_POLICY_WRITE = 1

# Request v2 flags & status bits (must match include/uapi/gate_uapi.h).
DG_REQ_FLAG_VERIFY_ASM = 1 << 0
DG_REQ_FLAG_RECORD_AUDIT = 1 << 1

DG_STATUS_OK = 1 << 0
DG_STATUS_ASM_PARITY = 1 << 1
DG_STATUS_AUDIT_LOGGED = 1 << 2
DG_STATUS_NESTED_CAPABLE = 1 << 3

# Shared mmap SPSC ring constants.
DG_SHM_RING_MAGIC = 0x4B564D41
DG_SHM_SLOTS = 64
DG_SHM_BYTES = 64 * 1024

# Nested virt_flags bits.
DG_VIRT_HYPERVISOR = 1 << 0
DG_VIRT_SVM = 1 << 1
DG_VIRT_VMX = 1 << 2
DG_VIRT_NPT_EPT = 1 << 3
DG_VIRT_NRIPS = 1 << 4
DG_VIRT_VMMCALL = 1 << 5

DG_GATE_INVALID32 = 0xFFFFFFFF

# Binary ABI structs.
LAYOUT_V1 = struct.Struct("=16I")           # 64B: abi, op, args[8], out[4], cpl, reserved
LAYOUT_V2 = struct.Struct("=22I5Q")         # 128B: abi, op, flags, inode_hint, args[8], out[4], asm_out[4], cpl, status, tsc, hash, seq, reserved[2]
LAYOUT_MM_INFO = struct.Struct("=2I7Q")     # 64B: abi, shm_order, shm_bytes, active_sessions, total_alloc_pages, slab_session_objs, slab_audit_objs, ring_submissions, reserved
LAYOUT_NESTED_INFO = struct.Struct("=4I16s16s2Q")  # 64B: abi, virt_flags, max_asid, cpl, hv_signature[16], cpu_vendor[16], efer_snapshot, reserved
LAYOUT_RING0_HW = struct.Struct("=4I4Q2I2Q2I6Q")  # 128B: abi, cpu_id, cpl, tr_selector, cr0, cr4, efer, pat_msr, gdtr_limit, idtr_limit, shm_pfn_base, shm_pte_flags, shm_pages_verified, irqs_enabled, tsc_khz_est, percpu_evals, reserved[4]
LAYOUT_AI_POLICY = struct.Struct("=6I5Q")        # 64B: abi, cmd, authority_mask, escalated_cpl, cap_rights, gate_override_op, policy_seq, ai_model_tag, last_exec_rax, last_mutation_tsc, reserved
LAYOUT_SHM_RING_HDR = struct.Struct("=4I6Q")  # 64B: magic, capacity, head, tail, produced_total, consumed_total, last_tsc, reserved[3]
LAYOUT_SHM_SLOT = struct.Struct("=16I2Q")   # 80B: op, flags, args[8], out[4], cpl, status, tsc_cycles, receipt_hash
LAYOUT_U32 = struct.Struct("=I")


def _ioc(direction: int, ioc_type: str, nr: int, size: int) -> int:
    return (direction << 30) | (size << 16) | (ord(ioc_type) << 8) | nr


def _ior(ioc_type: str, nr: int, size: int) -> int:
    return _ioc(2, ioc_type, nr, size)


def _iowr(ioc_type: str, nr: int, size: int) -> int:
    return _ioc(3, ioc_type, nr, size)


DG_IOCTL_EVAL = _iowr("L", 0x40, LAYOUT_V1.size)
DG_IOCTL_EVAL_V2 = _iowr("L", 0x41, LAYOUT_V2.size)
DG_IOCTL_MM_INFO = _ior("L", 0x42, LAYOUT_MM_INFO.size)
DG_IOCTL_RING_KICK = _iowr("L", 0x43, LAYOUT_U32.size)
DG_IOCTL_NESTED_INFO = _ior("L", 0x44, LAYOUT_NESTED_INFO.size)
DG_IOCTL_RING0_HW = _ior("L", 0x45, LAYOUT_RING0_HW.size)
DG_IOCTL_AI_POLICY = _iowr("L", 0x46, LAYOUT_AI_POLICY.size)

OPERATIONS: dict[str, tuple[int, int]] = {
    "info": (0, 0),
    "build-queue": (1, 5),
    "output-span": (2, 5),
    "workflow-admission": (3, 3),
    "approved-plan": (4, 1),
    "research-cycle": (5, 4),
    "validation-admission": (6, 2),
    "validation-cycle": (7, 7),
    "fork-plan": (8, 1),
    "release-route": (9, 1),
    "effort-gate": (10, 5),
    "workflow-view": (11, 4),
    "workflow-interval": (12, 4),
    "mm-pressure": (13, 5),
    "fs-quota-gate": (14, 6),
    "ring-transition": (15, 4),
    "ai-context-budget": (16, 4),
    "nested-virt-gate": (17, 5),
}
OP_NAMES: dict[int, str] = {op_id: name for name, (op_id, _) in OPERATIONS.items()}

PHASES = [
    "OFF", "PLAN", "APPROVAL", "ACQUIRE", "DRAFT",
    "RUN", "VERIFY", "EXTEND", "READY", "CHECKPOINT",
]
MM_TIERS = ["NORMAL", "LOW_RECLAIM", "HIGH_THROTTLE", "OOM_VETO"]
FS_VERDICTS = [
    "DENIED_OFFLINE_OR_VETO",
    "READ_ONLY_STAT",
    "DENIED_NO_WRITE_PERM",
    "DENIED_NO_QUOTA_FLAG",
    "DENIED_QUOTA_EXCEEDED",
    "ADMITTED",
]
RING_TRANSITIONS = {
    0: "DENIED",
    1: "R3_TO_R2_CALL",
    2: "R2_TO_R1_CALL",
    3: "R1_TO_R0_CALL",
    4: "R3_TO_R0_SYSCALL_OR_EXIT",
    5: "IRET_RETURN",
}
AI_EFFORT_MAP = {
    0: "low",
    1: "low",
    2: "high",
    3: "max",
}
NESTED_MODES = {
    0: "DENIED",
    1: "SHADOW_ONLY",
    2: "SVM_NPT_ADMIT",
    3: "VMX_EPT_ADMIT",
}


def _require_linux_x86_64() -> None:
    if (
        platform.system() != "Linux"
        or platform.machine() not in ("x86_64", "amd64")
        or struct.calcsize("P") != 8
    ):
        raise RuntimeError("This client is scoped to native 64-bit x86 Linux.")


def resolve_operation(op_name: str | int) -> tuple[str, int, int]:
    """Resolve an operation name or numeric ID (0..17) to (name, op_id, argc)."""
    if isinstance(op_name, int):
        if op_name not in OP_NAMES:
            raise ValueError(f"Unknown operation id: {op_name}")
        name = OP_NAMES[op_name]
        op_id, argc = OPERATIONS[name]
        return name, op_id, argc
    if isinstance(op_name, str):
        if op_name in OPERATIONS:
            op_id, argc = OPERATIONS[op_name]
            return op_name, op_id, argc
        try:
            parsed = int(op_name, 0)
        except ValueError as exc:
            raise ValueError(f"Unknown operation: {op_name}") from exc
        return resolve_operation(parsed)
    raise TypeError(f"Unsupported operation specifier: {op_name!r}")


def _validate_args(op_name: str, argc: int, args: tuple[int, ...] | list[int]) -> list[int]:
    if len(args) != argc:
        raise ValueError(f"{op_name} requires {argc} uint32 arguments, got {len(args)}")
    validated: list[int] = []
    for a in args:
        if type(a) is not int or not (0 <= a <= 0xFFFFFFFF):
            raise ValueError(f"{op_name} arguments must be uint32 (0..0xffffffff), got {a!r}")
        validated.append(a)
    return validated


def evaluate_v1(
    op_name: str | int,
    *args: int,
    device_path: str = DEVICE,
) -> dict[str, Any]:
    """Evaluate an operation (0..17) via ABI v1 (64B struct) on /dev/kernel_decision_gates."""
    _require_linux_x86_64()
    name, op_id, argc = resolve_operation(op_name)
    vargs = _validate_args(name, argc, args)
    padded = vargs + [0] * (8 - argc)
    request = bytearray(LAYOUT_V1.pack(ABI_V1, op_id, *padded, 0, 0, 0, 0, 0, 0))
    fd = os.open(device_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, DG_IOCTL_EVAL, request, True)
    finally:
        os.close(fd)
    res = LAYOUT_V1.unpack(request)
    if res[0] != ABI_V1 or res[1] != op_id or res[14] != 0 or res[15] != 0:
        raise RuntimeError(
            f"Unexpected ABI/op/CPL/reserved in v1 reply: abi={res[0]} op={res[1]} cpl={res[14]} reserved={res[15]}"
        )
    words = list(res[10:14])
    return {
        "abi": res[0],
        "op": op_id,
        "operation": name,
        "cpl": res[14],
        "words": words,
        "out": words,
    }


evaluate = evaluate_v1


def evaluate_v2(
    op_name: str | int,
    *args: int,
    verify_asm: bool = True,
    record_audit: bool = True,
    inode_hint: int = 1,
    device_path: str = DEVICE,
) -> dict[str, Any]:
    """Evaluate an operation (0..17) via ABI v2 (128B struct) with C/ASM parity and audit."""
    _require_linux_x86_64()
    name, op_id, argc = resolve_operation(op_name)
    vargs = _validate_args(name, argc, args)
    if type(inode_hint) is not int or not (0 <= inode_hint <= 0xFFFFFFFF):
        raise ValueError(f"inode_hint must be uint32, got {inode_hint!r}")
    flags = 0
    if verify_asm:
        flags |= DG_REQ_FLAG_VERIFY_ASM
    if record_audit:
        flags |= DG_REQ_FLAG_RECORD_AUDIT
    padded = vargs + [0] * (8 - argc)
    request = bytearray(
        LAYOUT_V2.pack(
            ABI_V2,
            op_id,
            flags,
            inode_hint,
            *padded,
            0, 0, 0, 0,
            0, 0, 0, 0,
            0,
            0,
            0, 0, 0, 0, 0,
        )
    )
    fd = os.open(device_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, DG_IOCTL_EVAL_V2, request, True)
    finally:
        os.close(fd)
    res = LAYOUT_V2.unpack(request)
    abi, r_op, _r_flags, _r_inode = res[0:4]
    out_words = list(res[12:16])
    asm_words = list(res[16:20])
    cpl, status = res[20], res[21]
    tsc_cycles, receipt_hash, session_seq = res[22], res[23], res[24]
    if abi != ABI_V2 or r_op != op_id or cpl != 0:
        raise RuntimeError(
            f"Unexpected ABI/op/CPL in v2 reply: abi={abi} op={r_op} cpl={cpl}"
        )
    if not (status & DG_STATUS_OK):
        raise RuntimeError(f"Kernel v2 evaluation failed (status=0x{status:x})")
    asm_parity = bool(status & DG_STATUS_ASM_PARITY)
    if verify_asm and op_id >= 1 and (not asm_parity or out_words != asm_words):
        raise RuntimeError(
            f"Ring 0 C vs ASM parity mismatch on {name}: c={out_words} asm={asm_words} status=0x{status:x}"
        )
    return {
        "abi": abi,
        "op": op_id,
        "operation": name,
        "out": out_words,
        "words": out_words,
        "asm_out": asm_words,
        "asm_parity": asm_parity,
        "tsc_cycles": tsc_cycles,
        "receipt_hash": receipt_hash,
        "session_seq": session_seq,
        "cpl": cpl,
        "status": status,
        "audit_logged": bool(status & DG_STATUS_AUDIT_LOGGED),
        "nested_capable": bool(status & DG_STATUS_NESTED_CAPABLE),
    }


def get_mm_info(device_path: str = DEVICE) -> dict[str, Any]:
    """Query Ring-0 slab and mmap shared ring telemetry via DG_IOCTL_MM_INFO."""
    _require_linux_x86_64()
    buf = bytearray(LAYOUT_MM_INFO.size)
    fd = os.open(device_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, DG_IOCTL_MM_INFO, buf, True)
    finally:
        os.close(fd)
    res = LAYOUT_MM_INFO.unpack(buf)
    return {
        "abi": res[0],
        "shm_order": res[1],
        "shm_bytes": res[2],
        "active_sessions": res[3],
        "total_alloc_pages": res[4],
        "slab_session_objs": res[5],
        "slab_audit_objs": res[6],
        "ring_submissions": res[7],
    }


def _decode_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def get_nested_info(device_path: str = DEVICE) -> dict[str, Any]:
    """Query Ring-0 CPUID + MSR_EFER virtualization telemetry via DG_IOCTL_NESTED_INFO."""
    _require_linux_x86_64()
    buf = bytearray(LAYOUT_NESTED_INFO.size)
    fd = os.open(device_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, DG_IOCTL_NESTED_INFO, buf, True)
    finally:
        os.close(fd)
    abi, virt_flags, max_asid, cpl, hv_raw, vendor_raw, efer, _ = LAYOUT_NESTED_INFO.unpack(buf)
    if cpl != 0:
        raise RuntimeError(f"Unexpected non-zero CPL from kernel nested info: {cpl}")
    return {
        "abi": abi,
        "virt_flags": virt_flags,
        "hypervisor": bool(virt_flags & DG_VIRT_HYPERVISOR),
        "svm": bool(virt_flags & DG_VIRT_SVM),
        "vmx": bool(virt_flags & DG_VIRT_VMX),
        "npt_ept": bool(virt_flags & DG_VIRT_NPT_EPT),
        "nrips": bool(virt_flags & DG_VIRT_NRIPS),
        "vmmcall": bool(virt_flags & DG_VIRT_VMMCALL),
        "max_asid": max_asid,
        "cpl": cpl,
        "hv_signature": _decode_cstr(hv_raw),
        "cpu_vendor": _decode_cstr(vendor_raw),
        "efer_snapshot": efer,
        "svme_enabled": bool(efer & (1 << 12)),
    }


def _decode_bitflags(value: int, bits: tuple[tuple[int, str], ...]) -> list[str]:
    return [name for bit, name in bits if value & (1 << bit)]


_CR0_BITS = (
    (0, "PE"), (1, "MP"), (2, "EM"), (3, "TS"), (4, "ET"),
    (5, "NE"), (16, "WP"), (18, "AM"), (29, "NW"), (30, "CD"), (31, "PG"),
)
_CR4_BITS = (
    (5, "PAE"), (7, "PGE"), (11, "UMIP"), (16, "FSGSBASE"),
    (18, "OSXSAVE"), (20, "SMEP"), (21, "SMAP"),
)
_EFER_BITS = (
    (0, "SCE"), (8, "LME"), (10, "LMA"), (11, "NXE"), (12, "SVME"),
)


def get_ring0_hw_info(device_path: str = DEVICE) -> dict[str, Any]:
    """Query Host Ring-0 CPU control registers, GDT/IDT/TR, page verification,
    and per-CPU evaluation counts via DG_IOCTL_RING0_HW (128B struct).
    """
    _require_linux_x86_64()
    buf = bytearray(LAYOUT_RING0_HW.size)
    fd = os.open(device_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, DG_IOCTL_RING0_HW, buf, True)
    finally:
        os.close(fd)
    res = LAYOUT_RING0_HW.unpack(buf)
    (
        abi, cpu_id, cpl, tr_selector,
        cr0, cr4, efer, pat_msr,
        gdtr_limit, idtr_limit,
        shm_pfn_base, shm_pte_flags,
        shm_pages_verified, irqs_enabled,
        tsc_khz_est, percpu_evals,
        _r0, _r1, _r2, _r3,
    ) = res
    if cpl != 0:
        raise RuntimeError(f"Unexpected non-zero CPL from DG_IOCTL_RING0_HW: {cpl}")
    return {
        "abi": abi,
        "cpu_id": cpu_id,
        "cpl": cpl,
        "tr_selector": tr_selector,
        "cr0": cr0,
        "cr0_flags": _decode_bitflags(cr0, _CR0_BITS),
        "cr4": cr4,
        "cr4_flags": _decode_bitflags(cr4, _CR4_BITS),
        "efer": efer,
        "efer_flags": _decode_bitflags(efer, _EFER_BITS),
        "pat_msr": pat_msr,
        "gdtr_limit": gdtr_limit,
        "idtr_limit": idtr_limit,
        "shm_pfn_base": shm_pfn_base,
        "shm_pte_flags": shm_pte_flags,
        "shm_pages_verified": shm_pages_verified,
        "irqs_enabled": bool(irqs_enabled),
        "tsc_khz_est": tsc_khz_est,
        "percpu_evals": percpu_evals,
    }


def _unpack_ai_policy(buf: bytearray) -> dict[str, Any]:
    (
        abi,
        cmd,
        authority_mask,
        escalated_cpl,
        cap_rights,
        gate_override_op,
        policy_seq,
        ai_model_tag,
        last_exec_rax,
        last_mutation_tsc,
        _reserved,
    ) = LAYOUT_AI_POLICY.unpack(buf)
    return {
        "abi": abi,
        "cmd": cmd,
        "authority_mask": authority_mask,
        "escalated_cpl": escalated_cpl,
        "cap_rights": cap_rights,
        "gate_override_op": gate_override_op,
        "policy_seq": policy_seq,
        "ai_model_tag": ai_model_tag,
        "last_exec_rax": last_exec_rax,
        "last_mutation_tsc": last_mutation_tsc,
    }


def get_ai_policy(device_path: str = DEVICE) -> dict[str, Any]:
    """Read current Ring-0 mutable AI policy state via DG_IOCTL_AI_POLICY."""
    _require_linux_x86_64()
    buf = bytearray(
        LAYOUT_AI_POLICY.pack(ABI_V2, DG_AI_POLICY_READ, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    )
    fd = os.open(device_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, DG_IOCTL_AI_POLICY, buf, True)
    finally:
        os.close(fd)
    return _unpack_ai_policy(buf)


def set_ai_policy(
    authority_mask: int,
    escalated_cpl: int,
    cap_rights: int,
    gate_override_op: int = 0,
    ai_model_tag: int = 0,
    last_exec_rax: int = 0,
    device_path: str = DEVICE,
) -> dict[str, Any]:
    """Mutate Ring-0 AI policy state via DG_IOCTL_AI_POLICY."""
    _require_linux_x86_64()
    if not (0 <= authority_mask <= 0xFFFFFFFF):
        raise ValueError(f"authority_mask out of uint32 range: {authority_mask}")
    if not (0 <= escalated_cpl <= 3):
        raise ValueError(f"escalated_cpl must be 0..3, got {escalated_cpl}")
    if not (0 <= cap_rights <= 0xFFFFFFFF):
        raise ValueError(f"cap_rights out of uint32 range: {cap_rights}")
    if not (0 <= gate_override_op < len(OPERATIONS)):
        raise ValueError(f"gate_override_op must be 0..17, got {gate_override_op}")
    if not (0 <= ai_model_tag <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError(f"ai_model_tag out of uint64 range: {ai_model_tag}")
    if not (0 <= last_exec_rax <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError(f"last_exec_rax out of uint64 range: {last_exec_rax}")

    buf = bytearray(
        LAYOUT_AI_POLICY.pack(
            ABI_V2,
            DG_AI_POLICY_WRITE,
            authority_mask,
            escalated_cpl,
            cap_rights,
            gate_override_op,
            0,
            ai_model_tag,
            last_exec_rax,
            0,
            0,
        )
    )
    fd = os.open(device_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.ioctl(fd, DG_IOCTL_AI_POLICY, buf, True)
    finally:
        os.close(fd)
    return _unpack_ai_policy(buf)


def _normalize_batch_item(item: Any) -> tuple[str, int, list[int], int]:
    default_flags = DG_REQ_FLAG_VERIFY_ASM | DG_REQ_FLAG_RECORD_AUDIT
    if isinstance(item, dict):
        op_spec = item["op"] if "op" in item else item["operation"]
        raw_args = item.get("args", [])
        flags = int(item.get("flags", default_flags))
    elif isinstance(item, (tuple, list)):
        if not item:
            raise ValueError("Empty batch item")
        op_spec = item[0]
        if len(item) >= 2 and isinstance(item[1], (list, tuple)):
            raw_args = list(item[1])
            flags = int(item[2]) if len(item) >= 3 else default_flags
        else:
            raw_args = list(item[1:])
            flags = default_flags
    else:
        raise TypeError(f"Unsupported batch item type: {type(item).__name__}")
    name, op_id, argc = resolve_operation(op_spec)
    vargs = _validate_args(name, argc, raw_args)
    return name, op_id, vargs, flags


def evaluate_ring_batch(
    items: list[Any] | tuple[Any, ...],
    device_path: str = DEVICE,
) -> list[dict[str, Any]]:
    """Submit a batch of evaluations via mmap(65536) SPSC shared ring + DG_IOCTL_RING_KICK."""
    _require_linux_x86_64()
    if not items:
        return []
    normalized = [_normalize_batch_item(it) for it in items]
    results: list[dict[str, Any]] = []
    fd = os.open(device_path, os.O_RDWR | os.O_CLOEXEC)
    try:
        with mmap.mmap(fd, DG_SHM_BYTES, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE) as mm:
            magic, capacity, head, tail, *_ = LAYOUT_SHM_RING_HDR.unpack(mm[:64])
            if magic != DG_SHM_RING_MAGIC or capacity != DG_SHM_SLOTS:
                raise RuntimeError(
                    f"Invalid shared ring header: magic=0x{magic:x} capacity={capacity}"
                )
            max_chunk = capacity - 1
            offset = 0
            while offset < len(normalized):
                chunk = normalized[offset : offset + max_chunk]
                _, _, head, tail, produced_total, *_ = LAYOUT_SHM_RING_HDR.unpack(mm[:64])
                slot_indices: list[int] = []
                cur_head = head
                for name, op_id, vargs, flags in chunk:
                    idx = cur_head % capacity
                    slot_off = 64 + idx * LAYOUT_SHM_SLOT.size
                    padded = vargs + [0] * (8 - len(vargs))
                    mm[slot_off : slot_off + LAYOUT_SHM_SLOT.size] = LAYOUT_SHM_SLOT.pack(
                        op_id, flags, *padded, 0, 0, 0, 0, 0, 0, 0, 0
                    )
                    slot_indices.append(idx)
                    cur_head = (cur_head + 1) % capacity
                # Update produced_total and head after writing all slots.
                mm[16:24] = struct.pack("=Q", produced_total + len(chunk))
                mm[8:12] = LAYOUT_U32.pack(cur_head)
                kick_buf = bytearray(LAYOUT_U32.pack(len(chunk)))
                fcntl.ioctl(fd, DG_IOCTL_RING_KICK, kick_buf, True)
                processed = LAYOUT_U32.unpack(kick_buf)[0]
                if processed != len(chunk):
                    raise RuntimeError(
                        f"Ring kick processed {processed} slots, expected {len(chunk)}"
                    )
                for idx, (name, op_id, _vargs, _flags) in zip(slot_indices, chunk):
                    slot_off = 64 + idx * LAYOUT_SHM_SLOT.size
                    unpacked = LAYOUT_SHM_SLOT.unpack(
                        mm[slot_off : slot_off + LAYOUT_SHM_SLOT.size]
                    )
                    s_op, _s_flags = unpacked[0], unpacked[1]
                    out_words = list(unpacked[10:14])
                    cpl, status = unpacked[14], unpacked[15]
                    tsc_cycles, receipt_hash = unpacked[16], unpacked[17]
                    if s_op != op_id or cpl != 0 or not (status & DG_STATUS_OK):
                        raise RuntimeError(
                            f"Invalid ring slot result for {name}: op={s_op} cpl={cpl} status=0x{status:x}"
                        )
                    results.append(
                        {
                            "op": op_id,
                            "operation": name,
                            "out": out_words,
                            "words": out_words,
                            "cpl": cpl,
                            "status": status,
                            "asm_parity": bool(status & DG_STATUS_ASM_PARITY),
                            "audit_logged": bool(status & DG_STATUS_AUDIT_LOGGED),
                            "tsc_cycles": tsc_cycles,
                            "receipt_hash": receipt_hash,
                        }
                    )
                offset += len(chunk)
    finally:
        os.close(fd)
    return results


def read_kvmaifs(mount_path: str | Path = KVMAIFS_DEFAULT_MOUNT) -> dict[str, str]:
    """Read all telemetry files from the mounted kvmaifs filesystem."""
    root = Path(mount_path)
    if not root.is_dir():
        raise FileNotFoundError(f"kvmaifs mount directory not found: {root}")
    data: dict[str, str] = {}
    for name in KVMAIFS_FILES:
        file_path = root / name
        if not file_path.exists():
            raise FileNotFoundError(f"kvmaifs file missing (is kvmaifs mounted?): {file_path}")
        data[name] = file_path.read_text(encoding="utf-8", errors="replace")
    return data


def _resolve_runner_path(runner_path: str | Path) -> Path:
    candidate = Path(runner_path)
    if candidate.is_file():
        return candidate
    if not candidate.is_absolute():
        repo_candidate = REPO_ROOT / candidate
        if repo_candidate.is_file():
            return repo_candidate
    raise FileNotFoundError(f"kvm_ring_runner binary not found at {runner_path}")


def evaluate_kvm_4ring(
    op_name: str | int,
    *args: int,
    runner_path: str | Path = DEFAULT_RUNNER_PATH,
) -> dict[str, Any]:
    """Execute kvm_ring_runner in hardware KVM (L2 4-ring + L3 nested VMRUN) and verify proof."""
    name, op_id, argc = resolve_operation(op_name)
    vargs = _validate_args(name, argc, args)
    runner = _resolve_runner_path(runner_path)
    cmd = [str(runner)]
    if not os.environ.get("KVM_RINGS_FIRMWARE") and DEFAULT_FIRMWARE_PATH.is_file():
        cmd.extend(["--firmware", str(DEFAULT_FIRMWARE_PATH)])
    cmd.extend(["eval", str(op_id), *[str(a) for a in vargs]])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"kvm_ring_runner failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"kvm_ring_runner returned non-JSON output: {proc.stdout!r}"
        ) from exc
    if result.get("cpl_hops") != [3, 2, 1, 0, 1, 2, 3]:
        raise RuntimeError(
            f"Unexpected 4-ring CPL traversal sequence: {result.get('cpl_hops')!r}"
        )
    if int(result.get("asm_parity", 0)) != 1:
        raise RuntimeError(
            f"KVM Ring 0 C vs ASM parity failed: {result!r}"
        )
    nested = result.get("nested_l3")
    if not isinstance(nested, dict):
        raise RuntimeError(f"Missing nested_l3 telemetry in kvm_ring_runner output: {result!r}")
    if int(nested.get("nested_executed", 0)) != 1:
        raise RuntimeError(f"Nested L3 VMRUN did not execute: {nested!r}")
    vmexit_raw = nested.get("vmexit_code")
    vmexit_code = int(vmexit_raw, 0) if isinstance(vmexit_raw, str) else int(vmexit_raw or 0)
    if vmexit_code != 0x81:
        raise RuntimeError(f"Unexpected nested L3 VMEXIT code: 0x{vmexit_code:x} (expected 0x81)")
    result["operation"] = name
    result["op"] = op_id
    return result


def _validate_machine_hex(code_hex: str, max_bytes: int, label: str) -> str:
    cleaned = code_hex.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        raise ValueError(f"{label} cannot be empty")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hex in {label}: {code_hex!r}") from exc
    if len(cleaned) != len(raw) * 2:
        raise ValueError(f"{label} must contain pure hex characters without spaces")
    if len(raw) > max_bytes:
        raise ValueError(f"{label} length {len(raw)}B exceeds max {max_bytes}B")
    return cleaned


def exec_kvm_ai_payload(
    target_cpl: int,
    cap_rights: int,
    code_hex: str,
    initial_rdi: int = 0,
    initial_rsi: int = 0,
    l3_code_hex: str = "",
    runner_path: str | Path | None = None,
    allow_fault: bool = False,
) -> dict[str, Any]:
    """Execute native x86-64 (and optional L3 nested SVM) machine code via kvm_ring_runner exec-ai."""
    if not (0 <= target_cpl <= 3):
        raise ValueError(f"target_cpl must be 0..3, got {target_cpl}")
    if not (0 <= cap_rights <= 0xFFFFFFFF):
        raise ValueError(f"cap_rights out of uint32 range: {cap_rights}")
    if not (0 <= initial_rdi <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError(f"initial_rdi out of uint64 range: {initial_rdi}")
    if not (0 <= initial_rsi <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError(f"initial_rsi out of uint64 range: {initial_rsi}")

    clean_code = _validate_machine_hex(code_hex, 256, "code_hex")
    clean_l3 = _validate_machine_hex(l3_code_hex, 128, "l3_code_hex") if l3_code_hex else ""

    runner = _resolve_runner_path(runner_path if runner_path is not None else DEFAULT_RUNNER_PATH)
    cmd = [str(runner)]
    if not os.environ.get("KVM_RINGS_FIRMWARE") and DEFAULT_FIRMWARE_PATH.is_file():
        cmd.extend(["--firmware", str(DEFAULT_FIRMWARE_PATH)])
    cmd.extend([
        "exec-ai",
        str(target_cpl),
        hex(cap_rights),
        clean_code,
        hex(initial_rdi),
        hex(initial_rsi),
    ])
    if clean_l3:
        cmd.append(clean_l3)

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"kvm_ring_runner exec-ai failed (rc={proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        ) from exc
    if not allow_fault and (proc.returncode != 0 or result.get("faulted")):
        raise RuntimeError(
            f"kvm_ring_runner exec-ai faulted/failed (rc={proc.returncode}): {result}"
        )
    return result


def _extract_words(receipt: dict[str, Any] | list[int] | tuple[int, ...]) -> list[int]:
    if isinstance(receipt, (list, tuple)):
        words = list(receipt)
    elif isinstance(receipt, dict):
        raw = receipt.get("out")
        if raw is None:
            raw = receipt.get("words")
        if raw is None:
            raw = receipt.get("c_out")
        if raw is None:
            raise ValueError("Receipt dictionary missing 'out'/'words'/'c_out'")
        words = list(raw)
    else:
        raise TypeError(f"Unsupported receipt type: {type(receipt).__name__}")
    if len(words) < 4:
        raise ValueError(f"Expected 4 output words, got {len(words)}")
    return [int(w) & 0xFFFFFFFF for w in words[:4]]


def decode_research(receipt: dict[str, Any] | list[int] | tuple[int, ...]) -> dict[str, Any]:
    if isinstance(receipt, dict) and receipt.get("operation") not in (None, "research-cycle"):
        raise ValueError("Wrong operation")
    words = _extract_words(receipt)
    lo, hi = words[0], words[1]
    value = lo | (hi << 32)
    if value == 0xFFFFFFFFFFFFFFFF:
        raise ValueError("The original gate rejected the research state")
    schedule = (value >> 48) & 0xFFFF
    phase = schedule & 0xF
    if phase >= len(PHASES):
        raise ValueError(f"Unknown phase: {phase}")
    return {
        "phase": PHASES[phase],
        "pending_mask": value & 0xFFFF,
        "observed_count": (value >> 16) & 0xFFFF,
        "pending_count": (value >> 32) & 0xFFFF,
        "next_lane_1_based": (schedule >> 4) & 0x1F,
        "remaining_attempts": schedule >> 9,
    }


def decode_mm_pressure(receipt: dict[str, Any] | list[int] | tuple[int, ...]) -> dict[str, Any]:
    words = _extract_words(receipt)
    if words[0] == DG_GATE_INVALID32:
        return {"valid": False, "tier": "INVALID", "admit": False, "raw": words}
    tier_id = words[0]
    tier = MM_TIERS[tier_id] if tier_id < len(MM_TIERS) else f"UNKNOWN({tier_id})"
    return {
        "valid": True,
        "tier_id": tier_id,
        "tier": tier,
        "reclaim_pages": words[1],
        "admit": bool(words[2]),
        "headroom_pages": words[3],
    }


def decode_fs_quota_gate(receipt: dict[str, Any] | list[int] | tuple[int, ...]) -> dict[str, Any]:
    words = _extract_words(receipt)
    if words[0] == DG_GATE_INVALID32:
        return {"valid": False, "verdict": "INVALID", "admitted": False, "raw": words}
    verdict_id = words[0]
    verdict = (
        FS_VERDICTS[verdict_id]
        if verdict_id < len(FS_VERDICTS)
        else f"UNKNOWN({verdict_id})"
    )
    return {
        "valid": True,
        "verdict_id": verdict_id,
        "verdict": verdict,
        "admitted": verdict_id in (1, 5),
        "remaining_inodes": words[1],
        "remaining_blocks": words[2],
        "post_blocks": words[3],
    }


def decode_ring_transition(receipt: dict[str, Any] | list[int] | tuple[int, ...]) -> dict[str, Any]:
    words = _extract_words(receipt)
    if words[0] == DG_GATE_INVALID32:
        return {"valid": False, "transition": "INVALID", "allowed": False, "raw": words}
    code = words[0]
    return {
        "valid": True,
        "code": code,
        "transition": RING_TRANSITIONS.get(code, f"UNKNOWN({code})"),
        "allowed": code != 0,
    }


def decode_ai_context_budget(receipt: dict[str, Any] | list[int] | tuple[int, ...]) -> dict[str, Any]:
    words = _extract_words(receipt)
    if words[0] == DG_GATE_INVALID32:
        return {"valid": False, "admitted": False, "raw": words}
    admitted = bool(words[0])
    tier = words[1]
    return {
        "valid": True,
        "admitted": admitted,
        "tier": tier,
        "reasoning_effort": AI_EFFORT_MAP.get(tier, "low"),
        "max_tokens": words[2],
        "available_tokens_remaining": words[3],
    }


def decode_nested_virt_gate(receipt: dict[str, Any] | list[int] | tuple[int, ...]) -> dict[str, Any]:
    words = _extract_words(receipt)
    if words[0] == DG_GATE_INVALID32:
        return {"valid": False, "mode": "INVALID", "admitted": False, "raw": words}
    mode_id = words[0]
    return {
        "valid": True,
        "mode_id": mode_id,
        "mode": NESTED_MODES.get(mode_id, f"UNKNOWN({mode_id})"),
        "admitted": bool(words[1]),
        "usable_asids": words[2],
        "vmexit_budget": words[3],
    }


DECODERS = {
    "research-cycle": decode_research,
    "mm-pressure": decode_mm_pressure,
    "fs-quota-gate": decode_fs_quota_gate,
    "ring-transition": decode_ring_transition,
    "ai-context-budget": decode_ai_context_budget,
    "nested-virt-gate": decode_nested_virt_gate,
}


def decode_operation(
    op_name: str | int,
    receipt: dict[str, Any] | list[int] | tuple[int, ...],
) -> dict[str, Any] | None:
    name, _, _ = resolve_operation(op_name)
    decoder = DECODERS.get(name)
    if decoder is None:
        return None
    return decoder(receipt)


def _parse_item_flag(spec: str) -> tuple[str, list[int]]:
    if ":" in spec:
        op_part, args_part = spec.split(":", 1)
        args = [int(x, 0) for x in args_part.split(",") if x.strip()]
    else:
        op_part = spec
        args = []
    return op_part.strip(), args


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    p_v1 = sub.add_parser("v1", help="Evaluate via ABI v1 ioctl")
    p_v1.add_argument("operation", help="Operation name or numeric id (0..17)")
    p_v1.add_argument("args", nargs="*", type=lambda s: int(s, 0))

    p_v2 = sub.add_parser("v2", help="Evaluate via ABI v2 ioctl with ASM parity + audit")
    p_v2.add_argument("operation", help="Operation name or numeric id (0..17)")
    p_v2.add_argument("args", nargs="*", type=lambda s: int(s, 0))
    p_v2.add_argument("--no-verify-asm", action="store_true")
    p_v2.add_argument("--no-audit", action="store_true")
    p_v2.add_argument("--inode-hint", type=lambda s: int(s, 0), default=1)

    p_rb = sub.add_parser("ring-batch", help="Submit batch via mmap SPSC ring")
    p_rb.add_argument("--json", dest="json_spec", help="JSON array of batch items")
    p_rb.add_argument(
        "--item",
        action="append",
        default=[],
        help="Batch item as op:arg0,arg1,... (repeatable)",
    )

    sub.add_parser("mm-info", help="Query kernel mm/slab/ring telemetry")
    sub.add_parser("nested-info", help="Query Ring-0 CPUID + EFER nested telemetry")
    sub.add_parser("ring0-hw", help="Query Ring-0 CR0/CR4/EFER/GDT/IDT/TR/per-CPU HW telemetry")

    p_fs = sub.add_parser("kvmaifs", help="Read mounted kvmaifs telemetry files")
    p_fs.add_argument("--mount", default=KVMAIFS_DEFAULT_MOUNT)

    p_4r = sub.add_parser("kvm-4ring", help="Execute 4-ring + L3 nested KVM runner")
    p_4r.add_argument("operation", help="Operation name or numeric id (0..17)")
    p_4r.add_argument("args", nargs="*", type=lambda s: int(s, 0))
    p_4r.add_argument("--runner", default=str(DEFAULT_RUNNER_PATH))

    p_pol = sub.add_parser("ai-policy", help="Read or mutate Ring-0 DG_IOCTL_AI_POLICY state")
    p_pol.add_argument("--set", action="store_true", help="Write updated Ring-0 policy")
    p_pol.add_argument("--authority-mask", type=lambda s: int(s, 0), default=0xFF)
    p_pol.add_argument("--escalated-cpl", type=lambda s: int(s, 0), default=0)
    p_pol.add_argument("--cap-rights", type=lambda s: int(s, 0), default=0xFF)
    p_pol.add_argument("--gate-override-op", type=lambda s: int(s, 0), default=0)
    p_pol.add_argument("--ai-model-tag", type=lambda s: int(s, 0), default=0x44535634)
    p_pol.add_argument("--last-exec-rax", type=lambda s: int(s, 0), default=0)

    p_ex = sub.add_parser("exec-ai", help="Execute native x86-64 / L3 code via kvm_ring_runner exec-ai")
    p_ex.add_argument("target_cpl", type=lambda s: int(s, 0))
    p_ex.add_argument("cap_rights", type=lambda s: int(s, 0))
    p_ex.add_argument("code_hex")
    p_ex.add_argument("--rdi", type=lambda s: int(s, 0), default=0)
    p_ex.add_argument("--rsi", type=lambda s: int(s, 0), default=0)
    p_ex.add_argument("--l3-code", default="")
    p_ex.add_argument("--runner", default=str(DEFAULT_RUNNER_PATH))
    p_ex.add_argument("--allow-fault", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    a = parser.parse_args(argv)

    if a.command == "v1":
        res = evaluate_v1(a.operation, *a.args)
        dec = decode_operation(res["operation"], res)
        if dec is not None:
            res["decoded"] = dec
        print(json.dumps(res, indent=2))
        return 0

    if a.command == "v2":
        res = evaluate_v2(
            a.operation,
            *a.args,
            verify_asm=not a.no_verify_asm,
            record_audit=not a.no_audit,
            inode_hint=a.inode_hint,
        )
        dec = decode_operation(res["operation"], res)
        if dec is not None:
            res["decoded"] = dec
        print(json.dumps(res, indent=2))
        return 0

    if a.command == "ring-batch":
        if a.json_spec:
            batch = json.loads(a.json_spec)
        elif a.item:
            batch = [_parse_item_flag(spec) for spec in a.item]
        else:
            batch = [
                ("research-cycle", [0x001, 0, 0x003, 0x001]),
                ("mm-pressure", [1024, 512, 64, 32, 0x1]),
                ("fs-quota-gate", [0x7, 10, 64, 100, 1024, 16]),
                ("ai-context-budget", [0x7, 512, 2048, 0]),
            ]
        res = evaluate_ring_batch(batch)
        for item in res:
            dec = decode_operation(item["operation"], item)
            if dec is not None:
                item["decoded"] = dec
        print(json.dumps(res, indent=2))
        return 0

    if a.command == "mm-info":
        print(json.dumps(get_mm_info(), indent=2))
        return 0

    if a.command == "nested-info":
        print(json.dumps(get_nested_info(), indent=2))
        return 0

    if a.command == "ring0-hw":
        print(json.dumps(get_ring0_hw_info(), indent=2))
        return 0

    if a.command == "kvmaifs":
        print(json.dumps(read_kvmaifs(a.mount), indent=2))
        return 0

    if a.command == "kvm-4ring":
        res = evaluate_kvm_4ring(a.operation, *a.args, runner_path=a.runner)
        dec = decode_operation(res["operation"], res)
        if dec is not None:
            res["decoded"] = dec
        print(json.dumps(res, indent=2))
        return 0

    if a.command == "ai-policy":
        if a.set:
            res = set_ai_policy(
                a.authority_mask,
                a.escalated_cpl,
                a.cap_rights,
                gate_override_op=a.gate_override_op,
                ai_model_tag=a.ai_model_tag,
                last_exec_rax=a.last_exec_rax,
            )
        else:
            res = get_ai_policy()
        print(json.dumps(res, indent=2))
        return 0

    if a.command == "exec-ai":
        res = exec_kvm_ai_payload(
            a.target_cpl,
            a.cap_rights,
            a.code_hex,
            initial_rdi=a.rdi,
            initial_rsi=a.rsi,
            l3_code_hex=a.l3_code,
            runner_path=a.runner,
            allow_fault=a.allow_fault,
        )
        print(json.dumps(res, indent=2))
        return 0

    parser.error(f"Unknown command: {a.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
