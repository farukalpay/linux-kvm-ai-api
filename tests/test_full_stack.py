#!/usr/bin/env python3
"""Comprehensive end-to-end verification suite for:
- Struct ABI layout invariants & Python decoders
- kvm/kvm_preflight.py
- build/test_gates_unit (C == ASM parity across ops 1..17)
- /dev/kernel_decision_gates (ABI v1, ABI v2 parity on all 17 ops, mm_info,
  nested_info, mmap SPSC ring batching via DG_IOCTL_RING_KICK)
- /sys/kernel/kvmaifs/{status,mm_stats,gates,audit_ring,ring_topology,nested_virt}
- build/kvm_ring_runner eval (4-ring CPL 3->2->1->0->1->2->3 + L3 VMRUN + Host Ring 0 match)
- build/kvm_ring_runner verify-isolation (#GP vec 13 + #PF vec 14 cr2=0x40000)
- ai/fireworks_bridge.py --kernel-only
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ai.kernel_client import (  # noqa: E402
    DG_DEVICE_PATH,
    DG_SHM_BYTES,
    KVMAIFS_DEFAULT_MOUNT,
    KVMAIFS_FILES,
    LAYOUT_AI_POLICY,
    LAYOUT_MM_INFO,
    LAYOUT_NESTED_INFO,
    LAYOUT_RING0_HW,
    LAYOUT_SHM_RING_HDR,
    LAYOUT_SHM_SLOT,
    LAYOUT_V1,
    LAYOUT_V2,
    decode_ai_context_budget,
    decode_fs_quota_gate,
    decode_mm_pressure,
    decode_nested_virt_gate,
    decode_research,
    decode_ring_transition,
    evaluate_kvm_4ring,
    evaluate_ring_batch,
    evaluate_v1,
    evaluate_v2,
    exec_kvm_ai_payload,
    get_ai_policy,
    get_mm_info,
    get_nested_info,
    get_ring0_hw_info,
    read_kvmaifs,
    set_ai_policy,
)
from kvm.kvm_preflight import require_kvm  # noqa: E402

# Test vectors for all 18 operations (0..17).
OP_TEST_VECTORS: dict[str, list[int]] = {
    "info": [],
    "build-queue": [0x0F, 0x0F, 0x00, 0x0F, 0x0F],
    "output-span": [1000, 100, 200, 120, 30],
    "workflow-admission": [0x215, 3, 3],
    "approved-plan": [0x027],
    "research-cycle": [0x001, 0, 0x003, 0x001],
    "validation-admission": [0x51F, 4],
    "validation-cycle": [0x13, 4, 4, 4, 4, 0, 0],
    "fork-plan": [0xFFF],
    "release-route": [0x031],
    "effort-gate": [0x007, 0, 1, 0, 3],
    "workflow-view": [1, 0x7F, 0, 0],
    "workflow-interval": [1, 200, 50, 120],
    "mm-pressure": [1024, 512, 64, 32, 0x1],
    "fs-quota-gate": [0x7, 10, 64, 100, 1024, 16],
    "ring-transition": [3, 2, 0x92, 0x3],
    "ai-context-budget": [0x7, 512, 2048, 0],
    "nested-virt-gate": [0x1B, 64, 2, 8, 500],
}

KVM_4RING_MULTI_OPS = [
    "research-cycle",
    "mm-pressure",
    "fs-quota-gate",
    "ring-transition",
    "ai-context-budget",
    "nested-virt-gate",
]


def _run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=check,
    )


def check_abi_and_decoders() -> None:
    assert LAYOUT_V1.size == 64, f"Expected 64B v1 struct, got {LAYOUT_V1.size}"
    assert LAYOUT_V2.size == 128, f"Expected 128B v2 struct, got {LAYOUT_V2.size}"
    assert LAYOUT_MM_INFO.size == 64, f"Expected 64B mm_info struct, got {LAYOUT_MM_INFO.size}"
    assert LAYOUT_NESTED_INFO.size == 64, f"Expected 64B nested_info struct, got {LAYOUT_NESTED_INFO.size}"
    assert LAYOUT_RING0_HW.size == 128, f"Expected 128B ring0_hw struct, got {LAYOUT_RING0_HW.size}"
    assert LAYOUT_AI_POLICY.size == 64, f"Expected 64B ai_policy struct, got {LAYOUT_AI_POLICY.size}"
    assert LAYOUT_SHM_RING_HDR.size == 64, f"Expected 64B shm header, got {LAYOUT_SHM_RING_HDR.size}"
    assert LAYOUT_SHM_SLOT.size == 80, f"Expected 80B shm slot, got {LAYOUT_SHM_SLOT.size}"

    r_dec = decode_research({"operation": "research-cycle", "words": [(1 << 16) | 0x2, (4 << 16) | 1, 0, 0]})
    assert r_dec["phase"] == "DRAFT"
    assert decode_mm_pressure([0, 16, 1, 448])["tier"] == "NORMAL"
    assert decode_fs_quota_gate([5, 54, 924, 908])["admitted"] is True
    assert decode_ring_transition([1, 0, 0, 0])["transition"] == "R3_TO_R2_CALL"
    assert decode_ai_context_budget([1, 2, 4096, 1000])["reasoning_effort"] == "high"
    assert decode_nested_virt_gate([2, 1, 63, 500])["mode"] == "SVM_NPT_ADMIT"
    print("[PASS] ABI struct sizes and Python decoders")


def check_kvm_preflight() -> None:
    info = require_kvm()
    assert info["api_version"] == 12, f"Unexpected KVM API version: {info}"
    proc = _run([sys.executable, str(REPO_ROOT / "kvm" / "kvm_preflight.py")], check=False)
    if proc.returncode != 0:
        raise AssertionError(
            f"kvm_preflight.py failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    parsed = json.loads(proc.stdout)
    assert parsed.get("kvm", {}).get("status") == "available", f"Unexpected preflight JSON: {parsed}"
    print("[PASS] kvm_preflight.py")


def check_unit_tests() -> None:
    unit_bin = REPO_ROOT / "build" / "test_gates_unit"
    if not unit_bin.is_file():
        raise FileNotFoundError(f"Missing unit test binary: {unit_bin}")
    proc = _run([str(unit_bin)], check=False)
    if proc.returncode != 0:
        raise AssertionError(
            f"test_gates_unit failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )
    print(f"[PASS] build/test_gates_unit: {proc.stdout.strip()}")


def check_kernel_module(device_path: str, mount_path: str) -> dict[str, list[int]]:
    host_outputs: dict[str, list[int]] = {}

    # ABI v1 check on info + research-cycle + op 17
    v1_info = evaluate_v1("info", device_path=device_path)
    assert v1_info["cpl"] == 0
    v1_rc = evaluate_v1("research-cycle", *OP_TEST_VECTORS["research-cycle"], device_path=device_path)
    assert v1_rc["cpl"] == 0

    # ABI v2 C == ASM parity across all 18 ops (0..17)
    for op_name, args in OP_TEST_VECTORS.items():
        res = evaluate_v2(op_name, *args, verify_asm=True, record_audit=True, device_path=device_path)
        assert res["cpl"] == 0, f"Non-zero CPL on {op_name}: {res}"
        if res["op"] >= 1:
            assert res["asm_parity"] is True, f"ASM parity failed on {op_name}: {res}"
            assert res["out"] == res["asm_out"], f"out != asm_out on {op_name}: {res}"
        assert res["tsc_cycles"] > 0, f"Expected non-zero TSC on {op_name}"
        assert res["receipt_hash"] != 0, f"Expected non-zero receipt hash on {op_name}"
        assert res["session_seq"] > 0, f"Expected positive session_seq on {op_name}"
        host_outputs[op_name] = res["out"]

    # MM info
    mm = get_mm_info(device_path=device_path)
    assert mm["shm_bytes"] == DG_SHM_BYTES, f"Unexpected shm_bytes: {mm}"
    assert mm["shm_order"] == 4, f"Unexpected shm_order: {mm}"
    assert mm["active_sessions"] >= 1, f"Expected >=1 active session: {mm}"

    # Nested info
    ni = get_nested_info(device_path=device_path)
    assert ni["cpl"] == 0
    assert ni["cpu_vendor"], f"Empty cpu_vendor: {ni}"

    # Ring-0 HW telemetry
    hw = get_ring0_hw_info(device_path=device_path)
    assert hw["abi"] == 2, f"Expected ring0_hw abi==2: {hw}"
    assert hw["cpl"] == 0, f"Expected ring0_hw cpl==0: {hw}"
    assert hw["shm_pages_verified"] == 16, f"Expected shm_pages_verified==16: {hw}"
    assert hw["percpu_evals"] >= 1, f"Expected percpu_evals>=1: {hw}"

    # DG_IOCTL_AI_POLICY read/write
    pol0 = get_ai_policy(device_path=device_path)
    assert pol0["abi"] == 2
    pol1 = set_ai_policy(
        0xAA, 0, 0xFF,
        gate_override_op=5,
        ai_model_tag=0x44535634,
        last_exec_rax=0xCAFEBABE,
        device_path=device_path,
    )
    assert pol1["authority_mask"] == 0xAA
    assert pol1["escalated_cpl"] == 0
    assert pol1["cap_rights"] == 0xFF
    assert pol1["gate_override_op"] == 5
    assert pol1["last_exec_rax"] == 0xCAFEBABE
    assert pol1["policy_seq"] == pol0["policy_seq"] + 1
    pol2 = get_ai_policy(device_path=device_path)
    assert pol2["policy_seq"] == pol1["policy_seq"]

    # mmap SPSC shared ring batch submission (DG_IOCTL_RING_KICK)
    batch_items = [(op_name, OP_TEST_VECTORS[op_name]) for op_name in KVM_4RING_MULTI_OPS]
    batch_res = evaluate_ring_batch(batch_items, device_path=device_path)
    assert len(batch_res) == len(batch_items)
    for item_name, slot_res in zip(KVM_4RING_MULTI_OPS, batch_res):
        assert slot_res["cpl"] == 0
        assert slot_res["asm_parity"] is True
        assert slot_res["out"] == host_outputs[item_name], (
            f"Ring batch output mismatch on {item_name}: {slot_res['out']} != {host_outputs[item_name]}"
        )

    # kvmaifs VFS checks
    kvmaifs = read_kvmaifs(mount_path=mount_path)
    for fname in KVMAIFS_FILES:
        assert kvmaifs[fname].strip(), f"Empty kvmaifs file: {fname}"

    print("[PASS] /dev/kernel_decision_gates (v1, v2 18-op parity, mm_info, nested_info, mmap ring) & kvmaifs")
    return host_outputs


def check_kvm_4ring(host_outputs: dict[str, list[int]] | None) -> None:
    runner = REPO_ROOT / "build" / "kvm_ring_runner"
    if not runner.is_file():
        raise FileNotFoundError(f"Missing kvm_ring_runner binary: {runner}")

    for op_name in KVM_4RING_MULTI_OPS:
        args = OP_TEST_VECTORS[op_name]
        res = evaluate_kvm_4ring(op_name, *args, runner_path=runner)
        assert res["cpl_hops"] == [3, 2, 1, 0, 1, 2, 3], f"Bad hops for {op_name}: {res}"
        assert res["asm_parity"] == 1, f"Bad asm_parity for {op_name}: {res}"
        nested = res["nested_l3"]
        assert nested["nested_executed"] == 1, f"L3 not executed for {op_name}: {nested}"
        vmexit_raw = nested["vmexit_code"]
        vmexit = int(vmexit_raw, 0) if isinstance(vmexit_raw, str) else int(vmexit_raw)
        assert vmexit == 0x81, f"Unexpected vmexit_code 0x{vmexit:x} for {op_name}"

        r0 = res.get("r0")
        assert isinstance(r0, dict), f"Missing r0 telemetry for {op_name}: {res}"
        assert r0["wp_extable_caught"] >= 1, f"Expected wp_extable_caught>=1 on {op_name}: {r0}"
        assert r0["tlb_invlpg_count"] >= 3, f"Expected tlb_invlpg_count>=3 on {op_name}: {r0}"
        assert r0["pmm_total_frames"] == 128, f"Expected pmm_total_frames==128 on {op_name}: {r0}"

        r1 = res.get("r1")
        assert isinstance(r1, dict), f"Missing r1 telemetry for {op_name}: {res}"
        assert r1["cap_verified"] == 1, f"Expected cap_verified==1 on {op_name}: {r1}"
        assert r1["pte_wx_violations"] == 0, f"Expected pte_wx_violations==0 on {op_name}: {r1}"

        r2 = res.get("r2")
        assert isinstance(r2, dict), f"Missing r2 telemetry for {op_name}: {res}"
        assert r2["fsck_ok"] == 1, f"Expected fsck_ok==1 on {op_name}: {r2}"
        assert r2["wal_state"] == 2, f"Expected wal_state==2 on {op_name}: {r2}"

        r3 = res.get("r3")
        assert isinstance(r3, dict), f"Missing r3 telemetry for {op_name}: {res}"
        assert r3["heap_canary_ok"] == 1, f"Expected heap_canary_ok==1 on {op_name}: {r3}"
        assert r3["syscall_fast_ok"] == 1, f"Expected syscall_fast_ok==1 on {op_name}: {r3}"

        if host_outputs is not None:
            kvm_c_out = [int(x) & 0xFFFFFFFF for x in res["c_out"]]
            assert kvm_c_out == host_outputs[op_name], (
                f"KVM Ring 0 c_out {kvm_c_out} != Host Ring 0 out {host_outputs[op_name]} on {op_name}"
            )

    # Isolation verification: all 4 hardware fault proofs
    iso_proc = _run([str(runner), "verify-isolation"], check=False)
    if iso_proc.returncode != 0:
        raise AssertionError(
            f"kvm_ring_runner verify-isolation failed (rc={iso_proc.returncode}): "
            f"{iso_proc.stderr.strip() or iso_proc.stdout.strip()}"
        )
    iso = json.loads(iso_proc.stdout)
    assert iso.get("isolation_verified") is True, f"Isolation not verified: {iso}"

    fault_entries = [v for v in iso.values() if isinstance(v, dict)]
    if isinstance(iso.get("cases"), list):
        fault_entries = iso["cases"]
    assert len(fault_entries) >= 4, f"Expected >=4 isolation fault proofs, got: {iso}"
    for entry in fault_entries:
        if "passed" in entry:
            assert entry["passed"] is True, f"Isolation fault case failed: {entry}"

    gp = iso.get("illegal_gate") or iso.get("gp_test") or iso.get("test_illegal_gate") or {}
    pf = iso.get("illegal_supervisor_read") or iso.get("pf_test") or iso.get("test_illegal_read") or {}
    priv = iso.get("privileged_insn") or iso.get("illegal_privileged_insn") or iso.get("cli_test") or {}
    nx = iso.get("user_nx_exec") or iso.get("nx_exec") or iso.get("illegal_nx_exec") or {}
    if gp:
        assert int(gp.get("fault_vector", gp.get("vector"))) == 13, f"Expected #GP (13), got {gp}"
    if pf:
        assert int(pf.get("fault_vector", pf.get("vector"))) == 14, f"Expected #PF (14), got {pf}"
        cr2_raw = pf.get("fault_cr2", pf.get("cr2"))
        cr2_val = int(cr2_raw, 0) if isinstance(cr2_raw, str) else int(cr2_raw)
        assert cr2_val == 0x40000, f"Expected CR2=0x40000, got 0x{cr2_val:x}"
    if priv:
        assert int(priv.get("fault_vector", priv.get("vector"))) == 13, f"Expected #GP (13), got {priv}"
    if nx:
        assert int(nx.get("fault_vector", nx.get("vector"))) == 14, f"Expected #PF (14), got {nx}"
        cr2_raw = nx.get("fault_cr2", nx.get("cr2"))
        cr2_val = int(cr2_raw, 0) if isinstance(cr2_raw, str) else int(cr2_raw)
        assert cr2_val == 0x67000, f"Expected CR2=0x67000, got 0x{cr2_val:x}"

    print("[PASS] build/kvm_ring_runner eval (6 ops, r0..r3 + L3 VMRUN) & verify-isolation (4 fault proofs)")

    # Autonomous Ring 3 -> Ring 0 privilege escalation + L3 machine-code execution proof
    ex0 = exec_kvm_ai_payload(
        0, 0xFF, "0f20c04831f8c3",
        initial_rdi=0x1337, initial_rsi=0x42,
        l3_code_hex="488d0437c3",
        runner_path=runner,
    )
    ai_ex = ex0.get("ai_exec") or {}
    assert ai_ex.get("executed") == 1, f"Expected ai_exec.executed==1: {ex0}"
    assert ai_ex.get("executed_at_cpl") == 0, f"Expected executed_at_cpl==0: {ex0}"
    assert ai_ex.get("l3_ai_executed") == 1, f"Expected l3_ai_executed==1: {ex0}"
    assert int(ai_ex.get("l3_vmexit_code", 0)) == 129, f"Expected l3_vmexit_code==129: {ex0}"
    r0_rax = ai_ex.get("ret_rax")
    r0_rax_val = int(r0_rax, 0) if isinstance(r0_rax, str) else int(r0_rax)
    l3_rax = ai_ex.get("l3_ret_rax")
    l3_rax_val = int(l3_rax, 0) if isinstance(l3_rax, str) else int(l3_rax)
    assert l3_rax_val == (r0_rax_val + 0x42) & 0xFFFFFFFFFFFFFFFF, (
        f"Expected L3 lea result 0x{r0_rax_val + 0x42:x}, got {l3_rax}"
    )

    # Same privileged instruction at target_cpl=3 MUST hardware-trap #GP(13)
    ex3 = exec_kvm_ai_payload(3, 0x0F, "0f20c0c3", runner_path=runner, allow_fault=True)
    assert ex3.get("faulted") is True, f"Expected CPL=3 mov %cr0 to fault: {ex3}"
    assert int(ex3.get("fault_vector", 0)) == 13, f"Expected #GP(13) at CPL=3, got: {ex3}"
    print("[PASS] kvm_ring_runner exec-ai (CPL=0 + L3 success vs CPL=3 #GP(13) trap)")


def check_fireworks_bridge_kernel_only() -> None:
    proc = _run(
        [
            sys.executable,
            str(REPO_ROOT / "ai" / "fireworks_bridge.py"),
            "--kernel-only",
        ],
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"fireworks_bridge.py --kernel-only failed (rc={proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    data = json.loads(proc.stdout)
    assert data["mode"] == "autonomous"
    sil = data["silicon_execution"]
    assert sil["kvm_ai_exec"]["ai_exec"]["executed_at_cpl"] == 0
    assert sil["kvm_ai_exec"]["ai_exec"]["l3_vmexit_code"] == 129
    assert sil["updated_policy"]["authority_mask"] == 0xFF
    assert sil["updated_policy"]["escalated_cpl"] == 0
    assert len(sil["spsc_gate_batch"]) >= 1

    adv = _run(
        [
            sys.executable,
            str(REPO_ROOT / "ai" / "fireworks_bridge.py"),
            "--mode",
            "advisory",
            "--kernel-only",
            "--op",
            "research-cycle",
        ],
        check=False,
    )
    if adv.returncode != 0:
        raise AssertionError(
            f"fireworks_bridge.py --mode advisory --kernel-only failed (rc={adv.returncode}):\n"
            f"{adv.stdout}\n{adv.stderr}"
        )
    adv_data = json.loads(adv.stdout)
    assert adv_data["kvm_4ring"]["cpl_hops"] == [3, 2, 1, 0, 1, 2, 3]
    assert adv_data["host_ring0"]["asm_parity"] is True
    assert adv_data["ring0_hw"]["shm_pages_verified"] == 16
    print("[PASS] ai/fireworks_bridge.py --kernel-only (autonomous + advisory)")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--skip-kmod", action="store_true", help="Skip /dev/kernel_decision_gates and kvmaifs checks")
    mode.add_argument("--require-kmod", action="store_true", help="Fail if /dev/kernel_decision_gates is unavailable")
    p.add_argument("--device", default=DG_DEVICE_PATH)
    p.add_argument("--kvmaifs-mount", default=KVMAIFS_DEFAULT_MOUNT)
    a = p.parse_args(argv)

    check_abi_and_decoders()
    check_kvm_preflight()
    check_unit_tests()

    kmod_present = Path(a.device).exists() and os.access(a.device, os.R_OK | os.W_OK)
    host_outputs: dict[str, list[int]] | None = None

    if a.skip_kmod:
        print("[SKIP] Kernel module & kvmaifs checks (--skip-kmod)")
    elif kmod_present:
        host_outputs = check_kernel_module(a.device, a.kvmaifs_mount)
    elif a.require_kmod:
        raise FileNotFoundError(
            f"{a.device} missing or inaccessible with --require-kmod"
        )
    else:
        print(f"[SKIP] {a.device} not present/accessible; skipping kmod checks")

    check_kvm_4ring(host_outputs)

    if not a.skip_kmod and kmod_present:
        check_fireworks_bridge_kernel_only()
    else:
        print("[SKIP] ai/fireworks_bridge.py --kernel-only (requires loaded kmod)")

    print("ALL FULL-STACK CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
