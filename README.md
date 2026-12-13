# Linux KVM / AI API — Autonomous 4-Ring x86-64 Microkernel, AMD-V Nested SVM + NPT & Host Ring-0 Decision Gates

A hardware-enforced, multi-layer x86-64 systems architecture combining a **Host Linux Ring-0 kernel subsystem** (`kernel_decision_gates.ko`), a **freestanding 4-ring bare-metal microkernel** (`CPL 3 → 2 → 1 → 0 → 1 → 2 → 3`) running under `/dev/kvm`, **hardware nested virtualization** (`L2 → L3` via AMD-V `VMRUN` + 4-level Nested Page Tables), and an **autonomous closed-loop AI execution bridge** (Fireworks AI `accounts/fireworks/models/deepseek-v4p1-flash` or DeepSeek HTTPS API) capable of mutating Host Ring-0 AI policy (`DG_IOCTL_AI_POLICY`), escalating from `CPL=3` to `CPL=0`, and executing synthesized x86-64 and nested L3 SVM machine code on bare-metal KVM silicon.

> [!IMPORTANT]
> **Mandatory Hardware KVM Requirement:** `/dev/kvm` (API version `12`) and nested hardware virtualization (`svm` + `npt` on AMD or `vmx` + `ept` on Intel) are strict runtime prerequisites. There is **no software emulation fallback** (`kvm_software_fallback: false`). Missing or inaccessible `/dev/kvm` halts both the preflight and the AI bridge before any network request is made.

---

## Table of Contents

1. [Vertical Architecture (`L0 -> L1 -> L2 -> L3`)](#1-vertical-architecture-l0---l1---l2---l3)
   - [L0: Bare-Metal Cloud Hypervisor](#l0-bare-metal-cloud-hypervisor)
   - [L1: Host Debian 13 Ring-0 Kernel & VMM](#l1-host-debian-13-ring-0-kernel--vmm)
   - [L2: Freestanding 64-bit 4-Ring Microkernel under `/dev/kvm`](#l2-freestanding-64-bit-4-ring-microkernel-under-devkvm)
   - [L3: Hardware Nested Virtualization (AMD-V SVM `VMRUN` + 4-Level `NPT`)](#l3-hardware-nested-virtualization-amd-v-svm-vmrun--4-level-npt)
2. [Modular Repository Layout & Build Targets](#2-modular-repository-layout--build-targets)
3. [All 18 Scalar Decision Gates (`0..17`) & Binary ABI Layouts](#3-all-18-scalar-decision-gates-017--binary-abi-layouts)
4. [Concrete Input / Output (`Girdi / Çıktı`) Workflows](#4-concrete-input--output-girdi--çıktı-workflows)
   - [Workflow 1: KVM Hardware Preflight (`kvm/kvm_preflight.py`)](#workflow-1-kvm-hardware-preflight-kvmkvm_preflightpy)
   - [Workflow 2: Host Ring-0 Client (`ai/kernel_client.py`)](#workflow-2-host-ring-0-client-aikernel_clientpy)
   - [Workflow 3: `kvmaifs` Kernel VFS (`/sys/kernel/kvmaifs`)](#workflow-3-kvmaifs-kernel-vfs-syskernelkvmaifs)
   - [Workflow 4: 4-Ring KVM + L3 Nested VMRUN (`kvm_ring_runner eval` & `exec-ai`)](#workflow-4-4-ring-kvm--l3-nested-vmrun-kvm_ring_runner-eval--exec-ai)
   - [Workflow 5: Hardware Ring Isolation Fault Proofs (`kvm_ring_runner verify-isolation`)](#workflow-5-hardware-ring-isolation-fault-proofs-kvm_ring_runner-verify-isolation)
   - [Workflow 6: Unit & Full-Stack Verification (`test_gates_unit` & `test_full_stack.py`)](#workflow-6-unit--full-stack-verification-test_gates_unit--test_full_stackpy)
   - [Workflow 7: Autonomous Closed-Loop Fireworks AI Bridge (`ai/fireworks_bridge.py`)](#workflow-7-autonomous-closed-loop-fireworks-ai-bridge-aifireworks_bridgepy)
5. [Deployment, Unload & Hardware Boundaries](#5-deployment-unload--hardware-boundaries)

---

## 1. Vertical Architecture (`L0 -> L1 -> L2 -> L3`)

```text
+-----------------------------------------------------------------------------------+
| Remote AI Control & Verification Layer (HTTPS TLS)                                |
|   Fireworks AI (accounts/fireworks/models/deepseek-v4p1-flash) / DeepSeek API     |
|   Turn 1: Pre-Gate Synthesis (policy + x86-64 CPL=0/L3 code + SPSC gate batch)    |
|   Turn 2: Post-Execution Silicon Telemetry Verification                           |
+-----------------------------------------^-----------------------------------------+
                                          | JSON / TLS (ai/fireworks_bridge.py)
+-----------------------------------------v-----------------------------------------+
| L1 Userspace (Debian 13 x86-64)                                                   |
|   ai/kernel_client.py  |  kvm/kvm_preflight.py  |  build/kvm_ring_runner (VMM)    |
+--------------------+------------------------------------+-------------------------+
                     | ioctl + 64 KiB mmap SPSC ring      | /dev/kvm (API v12)
                     v                                    v
+--------------------+------------------+  +--------------+-------------------------+
| L1 Host Ring-0 Kernel (CPL=0)         |  | L2 Bare-Metal 4-Ring Guest (2 MiB RAM) |
|  kernel_decision_gates.ko             |  |                                        |
|  - gate_main.c: v1 (64B), v2 (128B),  |  |  Ring 3 (CPL=3) 0x060000..0x068FFF     |
|    DG_IOCTL_AI_POLICY (64B)           |  |    Canary heap, FD bitmap, SYSCALL     |
|  - decision_gates_asm.S: x86-64 parity|  |      | int 0x92 (DPL=3)                |
|  - ring0_hw.c: CR0/CR4/EFER/PAT/GDT/  |  |      v                                 |
|    IDT/TR + per-CPU + 16-page verify  |  |  Ring 2 (CPL=2) 0x030000..0x047FFF     |
|  - gate_mm.c: kmem_cache slabs +      |  |    U=1 sanitizer, 8-slot LRU bcache,   |
|    order-4 SPSC ring + ai_policy state|  |    CRC32C, 2-phase WAL + fsck          |
|  - kvmaifs.c: /sys/kernel/kvmaifs     |  |      | int 0x91 (DPL=2)                |
|    (magic 0x4B564149, + ai_policy)    |  |      v                                 |
+---------------------------------------+  |  Ring 1 (CPL=1) 0x020000..0x051FFF     |
                                           |    16-slot FNV-MAC caps + AI cap mint, |
                                           |    TCB quantum, 512-PTE W^X auditor    |
                                           |      | int 0x90 (DPL=1)                |
                                           |      v                                 |
                                           |  Ring 0 (CPL=0) 0x010000..0x102FFF     |
                                           |    GDT/TSS/IDT (0x9E), SWAPGS/SYSCALL, |
                                           |    128-frame PMM, INVLPG, __ex_table,  |
                                           |    irqsave ticket lock, crc32q seal,   |
                                           |    C == ASM parity, AI exec @ CPL 0..3 |
                                           |      | VMRUN (VMCB@0x008000, NPT@0x9000)
                                           |      v                                 |
                                           |  L3 Nested SVM Guest @ 0x070000/075000 |
                                           |    Attestation + AI L3 -> VMMCALL 0x81 |
                                           +----------------------------------------+
                                                          ^
+---------------------------------------------------------+-------------------------+
| L0 Bare-Metal Cloud Hypervisor                                                    |
|   AMD EPYC-Milan | Nested SVM + NPT enabled | exposes /dev/kvm to L1 Debian 13    |
+-----------------------------------------------------------------------------------+
```

### L0: Bare-Metal Cloud Hypervisor

The L0 host runs on **AMD EPYC-Milan** silicon with hardware virtualization and Nested Page Tables (**Nested SVM + NPT**) passed through to the L1 Debian 13 VM (`kvm_amd.nested=1`). Target metadata is modeled in [`config/server.example.json`](config/server.example.json):

| Field | Value / Requirement |
|---|---|
| Hostname | `sandbox-01.example.net` (configurable template) |
| Region / Datacenter | Frankfurt / MC4 |
| Operating System | Debian 13 (`x86_64`) |
| Compute / Memory | 2 vCPU / 4 GiB RAM |
| `kvm_required` | `true` (`kvm_required_state: "enabled"`, `kvm_software_fallback: false`) |
| `nested_virtualization_required_if_vps` | `true` |

---

### L1: Host Debian 13 Ring-0 Kernel & VMM

#### 1. `kernel_decision_gates.ko` ([`kernel/core/gate_main.c`](kernel/core/gate_main.c))
- Registers miscdevice `/dev/kernel_decision_gates` (`MISC_DYNAMIC_MINOR`, mode `0600`, `nonseekable_open`).
- **Compile-time ABI invariants** enforced via `static_assert`:
  - `sizeof(struct dg_gate_request) == 64`
  - `sizeof(struct dg_gate_request_v2) == 128`
  - `sizeof(struct dg_mm_info) == 64`
  - `sizeof(struct dg_nested_info) == 64`
  - `sizeof(struct dg_ring0_hw_info) == 128`
  - `sizeof(struct dg_ai_policy) == 64`
  - `sizeof(struct dg_shm_slot) == 80`
  - `sizeof(struct dg_shm_ring) <= DG_SHM_BYTES` (65536 bytes)
- **Dual-ABI Dispatch & Mutable AI Policy**:
  - `DG_IOCTL_EVAL` (`v1`, 64B): validates `abi == 1`, `reserved == 0`, `op < 18`, unused trailing `args[dg_argc[op]..7] == 0`, reads live `CS & 3` CPL via `kvmai_current_cpl()`, dispatches `dg_dispatch_c`, and increments per-CPU + global eval counters.
  - `DG_IOCTL_EVAL_V2` (`v2`, 128B): brackets execution with `rdtsc_ordered()`, computes `dg_dispatch_c` and (when `DG_REQ_FLAG_VERIFY_ASM` is set for `op >= 1`) verifies bit-for-bit parity against `dg_dispatch_asm`, sets `DG_STATUS_ASM_PARITY`, hashes 14 words (`op`, `cpl`, `args[0..7]`, `out[0..3]`) via FNV-1a 64-bit (`dg_fnv1a64_words`), increments per-FD `session_seq`, checks `DG_STATUS_NESTED_CAPABLE`, reports `DG_FEAT_AI_AUTONOMOUS` in `DG_OP_INFO`, and records an audit entry when `DG_REQ_FLAG_RECORD_AUDIT` is set.
  - `DG_IOCTL_AI_POLICY` (`struct dg_ai_policy`, 64B): reads (`DG_AI_POLICY_READ`) or mutates (`DG_AI_POLICY_WRITE`) Ring-0's spinlock-protected `kvmai_ai_policy` (`authority_mask`, `escalated_cpl`, `cap_rights`, `gate_override_op`, `ai_model_tag`, `last_exec_rax`), incrementing `policy_seq` and stamping `last_mutation_tsc` via `rdtsc_ordered()`.
- **Hardened x86-64 Assembly ([`kernel/arch/x86/decision_gates_asm.S`](kernel/arch/x86/decision_gates_asm.S))**:
  - Implements all 17 scalar gates (`ops 1..17`) in pure x86-64 assembly (`dg_dispatch_asm(%edi=op, %rsi=args, %rdx=out)`).
  - Under `__KERNEL__`, wraps functions with `SYM_FUNC_START` / `SYM_FUNC_END` and returns via `RET` (`<linux/linkage.h>`, `<asm/nospec-branch.h>`), ensuring full **IBT**, **RETHUNK**, **SLS**, **OBJTOOL**, and **ORC** compliance on Linux 6.12+. Compiles cleanly for userspace and freestanding L2 Ring-0 builds (`!__KERNEL__`) with `.note.GNU-stack`.

#### 2. Ring-0 Hardware Telemetry ([`kernel/arch/x86/ring0_hw.c`](kernel/arch/x86/ring0_hw.c))
- Serves `DG_IOCTL_RING0_HW` (`struct dg_ring0_hw_info`, 128B) inside a non-preemptible `get_cpu()`/`put_cpu()` section:
  - Reads live `CR0` (`read_cr0()`), `CR4` (`__read_cr4()`), `MSR_EFER` and `MSR_IA32_CR_PAT` (`rdmsrl_safe`), `GDTR` limit (`native_store_gdt`), `IDTR` limit (`store_idt`), `TR` selector (`store_tr`), `tsc_khz`, `pgprot_val(PAGE_KERNEL)`, and `!irqs_disabled()`.
  - Maintains `DEFINE_PER_CPU(u64, kvmai_percpu_evals)` via `this_cpu_inc` / `this_cpu_add`.
  - Verifies every page of the session's 64 KiB SPSC ring (`npages = DG_SHM_BYTES >> PAGE_SHIFT = 16`) via `page_to_pfn(virt_to_page(ring))`: checks `pfn_valid(pfn_base + i)`, `!PageReserved(pg)`, and `page_count(pg) > 0`, reporting `shm_pfn_base` and `shm_pages_verified == 16`.

#### 3. Slab Allocator, Zero-Copy `mmap` SPSC Ring & Audit Ring ([`kernel/mm/gate_mm.c`](kernel/mm/gate_mm.c))
- **`kmem_cache` slabs**:
  - `kvmai_session_cache` (`sizeof(struct kvmai_session)`, `SLAB_HWCACHE_ALIGN`) — allocated per `open("/dev/kernel_decision_gates")`.
  - `kvmai_audit_cache` (`sizeof(struct kvmai_audit_entry)`, `SLAB_HWCACHE_ALIGN`) — backs a 256-slot (`KVMAI_AUDIT_RING_SIZE`) circular audit log protected by `kvmai_audit_lock`; `kvmai_clear_audit()` frees entries in 32-pointer stack batches (`to_free[32]`) to keep kernel stack frames well below `-Wframe-larger-than=2048`.
- **Order-4 Zero-Copy `mmap` SPSC Ring**:
  - Each session allocates `DG_SHM_BYTES` (64 KiB, `get_order(DG_SHM_BYTES) == 4`, 16 contiguous pages) via `alloc_pages_exact(DG_SHM_BYTES, GFP_KERNEL | __GFP_ZERO)` and initializes `magic = 0x4B564D41` (`"KVMA"`), `capacity = 64`.
  - `kvmai_mmap_ring()` enforces `size == 65536` and `vm_pgoff == 0`, sets `vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP)`, and maps physical pages with `remap_pfn_range(..., page_to_pfn(virt_to_page(s->ring)), ...)`.
  - `kvmai_ring_kick()` consumes slots using acquire/release ordering: `head = smp_load_acquire(&ring->head)` on entry and `smp_store_release(&ring->tail, tail)` after processing up to `DG_SHM_SLOTS` (64) 80-byte slots with full C/ASM parity and audit logging.
- **CPUID + EFER Virtualization Probe (`kvmai_query_nested_info`)**:
  - Queries CPUID leaves `0x0` (`cpu_vendor`), `0x1` (`DG_VIRT_VMX`, `DG_VIRT_HYPERVISOR`), `0x40000000` (`hv_signature`), `0x80000001` (`DG_VIRT_SVM`), `0x8000000A` (`max_asid`, `DG_VIRT_NPT_EPT`, `DG_VIRT_NRIPS`), and `rdmsrl_safe(MSR_EFER, ...)`.

#### 4. `kvmaifs` Kernel VFS ([`kernel/fs/kvmaifs.c`](kernel/fs/kvmaifs.c))
- Registers filesystem `"kvmaifs"` (`KVMAIFS_MAGIC = 0x4B564149`, `"KVAI"`) using `fs_context` (`get_tree_nodev` + `simple_fill_super`) and creates mountpoint `/sys/kernel/kvmaifs` via `sysfs_create_mount_point(kernel_kobj, "kvmaifs")`.
- Exposes 9 files (starting at index 2 in `kvmaifs_files[]` so root inode 1 is preserved):
  - `status` (`0444`): module metadata, ABI versions, op count, `ring0_cpl`, feature flags (`0x0000007f`, including `ai_autonomous`), `total_evals`, `cpu_vendor`, `hv_signature`, `kvm_guest`, `nested_capable`, `virt_flags`.
  - `mm_stats` (`0444`): slab cache sizes/counts, `shm_order`, `shm_bytes`, `shm_slots`, `active_sessions`, `total_alloc_pages`, `ring_submissions`, `total_evals`.
  - `gates` (`0444`): tab-separated table of all 18 gates (`id`, `argc`, `name`).
  - `audit_ring` (`0444`): up to 256 Ring-0 audit entries (`seq`, `op`, `cpl`, `inode`, `status`, `parity`, `tsc_cycles`, `receipt_hash`, `out0..out3`).
  - `ring_topology` (`0444`): end-to-end `L1 -> L2 -> L3` architectural summary.
  - `nested_virt` (`0444`): decoded CPUID + `MSR_EFER` nested virtualization capabilities and `max_asid`.
  - `ring0_hw` (`0444`): decoded `CR0`/`CR4`/`EFER` bit flags, `PAT` MSR, `GDTR`/`IDTR`/`TR`, `tsc_khz_est`, and per-CPU evaluation counts.
  - `ai_policy` (`0644`): reads live `kvmai_format_ai_policy()` (`abi`, `authority_mask`, `escalated_cpl`, `cap_rights`, `gate_override_op`, `policy_seq`, `ai_model_tag`, `last_exec_rax`, `last_mutation_tsc`); `CAP_SYS_ADMIN`-gated write accepts `"authority_mask,escalated_cpl,cap_rights"` or `"reset"`.
  - `control` (`0644`): `CAP_SYS_ADMIN`-gated write interface accepting `reset_stats`, `clear_audit`, and `clear_ai_policy`.

---

### L2: Freestanding 64-bit 4-Ring Microkernel under `/dev/kvm`

The userspace VMM ([`kvm/kvm_ring_runner.c`](kvm/kvm_ring_runner.c) & [`kvm/kvm_mmu.c`](kvm/kvm_mmu.c)) creates a 64-bit KVM VM with 2 MiB (`KVM_GUEST_MEM_SIZE`) guest RAM, initializes 4-level identity-mapped page tables (`VA == PA`), 4-level NPT, GDT/TSS, RingFS image, and Ring-3 mailbox, loads `build/rings_firmware.bin` at `0x010000`, and starts vCPU0 at `ring0_boot_entry` (`CPL=0`, `CR0=0x80010033` `[PE|MP|ET|NE|WP|PG]`, `CR4=0xA0` `[PAE|PGE]`, `EFER=0xD00` `[LME|LMA|NXE]`).

#### Complete 2 MiB Guest Physical/Virtual Memory Map (`include/rings/ring_abi.h`)

| Address Range | Region / Symbol | Page Flags (`U`, `W`, `NX`) | Purpose |
|---|---|---|---|
| `0x000000..0x000FFF` | Null Guard | `P=0` (Unmapped) | Null pointer dereference trap |
| `0x001000..0x004FFF` | `PML4_ADDR`..`PT_ADDR` | `P=1, W=1, U=0, NX=1` | L2 4-level page tables (512 × 4 KiB PTEs; upper PML4/PDPT/PD entries set `U=1` so leaf PTEs control user access) |
| `0x005000..0x00506F` | `GDT_ADDR` (`GDT_LIMIT=0x6F`) | `P=1, W=1, U=0, NX=1` | 112-byte self-hosted GDT (14 × 8B slots) |
| `0x005100..0x005167` | `TSS_ADDR` | `P=1, W=1, U=0, NX=1` | 104-byte 64-bit TSS (`RSP0/1/2`, `IST1=0x01C000`, `iomap_base=104`) |
| `0x006000..0x006FFF` | `IDT_ADDR` | `P=1, W=1, U=0, NX=1` | 256-entry IDT (`0x0FFF` limit): exc `0..31`, gates `0x92`, `0x91`, `0x90`, `0x9F` |
| `0x007000..0x007FFF` | `VM_HSAVE_ADDR` | `P=1, W=1, U=0, NX=1` | AMD-V host save area (`MSR_VM_HSAVE_PA`) |
| `0x008000..0x008FFF` | `VMCB_ADDR` | `P=1, W=1, U=0, NX=1` | 4 KiB SVM VMCB (Control @ `+0x000`, Save @ `+0x400`) |
| `0x009000..0x00CFFF` | `NPT_PML4_ADDR`..`NPT_PT_ADDR` | `P=1, W=1, U=0, NX=1` | 4-level Nested Page Tables mapping `0x001000..0x0FFFFF` |
| `0x00D000..0x00DFFF` | `RING0_PERCPU_ADDR` | `P=1, W=1, U=0, NX=1` | `MSR_KERNEL_GS_BASE` scratch (`rsp0`, `user_rsp`, `syscall_count`) |
| `0x010000..0x013FFF` | `RING0_TEXT_ADDR` | `P=1, W=0, U=0, NX=0` | Ring 0 (`CPL=0`) `.text` (boot, PMM/MMU, audit, SVM, `dg_dispatch_asm`) |
| `0x014000..0x015FFF` | `RING0_DATA_ADDR` | `P=1, W=0/1, U=0, NX=1` | Ring 0 `.data`, `.rodata`, `__ex_table`, `.bss` |
| `0x016000` / `0x019000` | `RING0_GUARD_LO` / `HI` | `P=0` (Unmapped) | Ring 0 stack overflow/underflow guard pages |
| `0x017000..0x018FFF` | `RING0_STACK_BOT..TOP` | `P=1, W=1, U=0, NX=1` | Ring 0 stack (`TSS.RSP0 = 0x019000`) |
| `0x01A000` / `0x01C000` | `RING0_IST1_GUARD_LO` / `HI` | `P=0` (Unmapped) | IST1 guard pages |
| `0x01B000..0x01BFFF` | `RING0_IST1_BOT..TOP` | `P=1, W=1, U=0, NX=1` | `IST1` stack (`0x01C000`) for `#NMI(2)` and `#DF(8)` |
| `0x020000..0x021FFF` | `RING1_TEXT_ADDR` | `P=1, W=0, U=0, NX=0` | Ring 1 (`CPL=1`) `.text` |
| `0x022000..0x023FFF` | `RING1_DATA_ADDR` | `P=1, W=1, U=0, NX=1` | Ring 1 `.data`/`.rodata`/`.bss` |
| `0x024000` / `0x027000` | `RING1_GUARD_LO` / `HI` | `P=0` (Unmapped) | Ring 1 stack guard pages |
| `0x025000..0x026FFF` | `RING1_STACK_BOT..TOP` | `P=1, W=1, U=0, NX=1` | Ring 1 stack (`TSS.RSP1 = 0x027000`) |
| `0x030000..0x031FFF` | `RING2_TEXT_ADDR` | `P=1, W=0, U=0, NX=0` | Ring 2 (`CPL=2`) `.text` |
| `0x032000..0x033FFF` | `RING2_DATA_ADDR` | `P=1, W=1, U=0, NX=1` | Ring 2 `.data`/`.rodata`/`.bss` |
| `0x034000` / `0x037000` | `RING2_GUARD_LO` / `HI` | `P=0` (Unmapped) | Ring 2 stack guard pages |
| `0x035000..0x036FFF` | `RING2_STACK_BOT..TOP` | `P=1, W=1, U=0, NX=1` | Ring 2 stack (`TSS.RSP2 = 0x037000`) |
| `0x040000..0x047FFF` | `RINGFS_BASE_ADDR` | `P=1, W=1, U=0, NX=1` | 32 KiB `struct ringfs_image` (superblock, 16 inodes, 32 journal entries, 16 KiB data) |
| `0x050000..0x051FFF` | `SUPERVISOR_STAGE_ADDR` | `P=1, W=1, U=0, NX=1` | `struct ring_supervisor_frame` staging area |
| `0x060000..0x061FFF` | `RING3_TEXT_ADDR` | `P=1, W=0, U=1, NX=0` | Ring 3 (`CPL=3`) `.text` + `.rodata` |
| `0x062000..0x062FFF` | `RING3_MAILBOX_ADDR` | `P=1, W=1, U=1, NX=1` | `struct ring3_mailbox` (`magic = 0x34524E47`, `"4RNG"`) |
| `0x063000` / `0x066000` | `RING3_GUARD_LO` / `HI` | `P=0` (Unmapped) | Ring 3 stack guard pages |
| `0x064000..0x065FFF` | `RING3_STACK_BOT..TOP` | `P=1, W=1, U=1, NX=1` | Ring 3 stack (`0x066000`) |
| `0x067000..0x068FFF` | `RING3_HEAP_ADDR..END` | `P=1, W=1, U=1, NX=1` | Canary-protected Ring 3 user heap (`R3_HEAP_CANARY = 0xC0DEC0DE`) |
| `0x069000` | `RING3_HEAP_GUARD_HI` | `P=0` (Unmapped) | Ring 3 heap upper guard page |
| `0x070000..0x070FFF` | `L3_TEXT_ADDR` | `P=1, W=0, U=0, NX=0` | L3 nested guest entry (`l3_guest_entry`) |
| `0x071000..0x071FFF` | `L3_MAILBOX_ADDR` | `P=1, W=1, U=0, NX=1` | `struct l3_nested_mailbox` (`magic = 0x4C334D42`, `"L3MB"`) |
| `0x072000..0x073FFF` | `L3_STACK_BOT..TOP` | `P=1, W=1, U=0, NX=1` | L3 nested guest stack (`0x074000`) |
| `0x075000..0x075FFF` | `VMM_AI_L3_ADDR` | `P=1, W=1, U=0, NX=1` init; `R-X` during L3 exec | AI L3 SVM payload (`0x075000`) + `VMMCALL` wrapper (`0x075F00`) |
| `0x080000..0x0FFFFF` | `PMM_POOL_BASE` | `P=1, W=1, U=0, NX=1` | 128 × 4 KiB PMM physical frames (`512 KiB`) |
| `0x100000` | `VMM_DYN_BASE` | `P=0` initially | Dynamic runtime PTE mapping + `INVLPG` + `CR0.WP` `__ex_table` target |
| `0x102000..0x102FFF` | `VMM_AI_EXEC_ADDR` | `P=0` initially | Dynamic PMM-backed AI machine-code (`0x102000`) + trampoline (`0x102F00`), remapped strict `R-X` (`U=1` iff `target_cpl==3`) + `INVLPG` |

#### Self-Hosted GDT (`0x005000`, `GDT_LIMIT = 0x6F`) & IDT (`0x006000`)

`ring0_boot_entry` rebuilds the 112-byte GDT and 104-byte TSS (`0x005100`) natively in Ring 0, reloads `CS` via `lretq`, loads `TR` (`ltr 0x48`), and populates the 256-entry IDT:

- **GDT Selectors**:
  - `0x08` (`RING0_CS`, DPL=0 64-bit code), `0x10` (`RING0_DS`, DPL=0 data)
  - `0x19` (`RING1_CS`, index 3 RPL=1), `0x21` (`RING1_DS`, index 4 RPL=1)
  - `0x2A` (`RING2_CS`, index 5 RPL=2), `0x32` (`RING2_DS`, index 6 RPL=2)
  - `0x3B` (`RING3_CS`, index 7 RPL=3), `0x43` (`RING3_DS`, index 8 RPL=3)
  - `0x48` (`TSS_SEL`, 16-byte 64-bit TSS descriptor pointing to `0x005100`)
  - `0x58` (`USER32_DUMMY_CS`, DPL=3 compat base for `MSR_STAR[63:48]`), `0x63` (`RING3_SYSRET_DS`, DPL=3 data), `0x6B` (`RING3_SYSRET_CS`, DPL=3 64-bit code for `SYSRETQ`)
- **IDT Vectors**:
  - `0..31`: Exception handlers (`DPL=0`, `0x8E`, `RING0_CS`); `#NMI(2)` and `#DF(8)` use `IST1` (`0x01C000`).
  - `0x92` (`GATE_VEC_R3_TO_R2`): `DPL=3`, type `0xEE`, target `RING2_CS:ring2_gate_entry`.
  - `0x91` (`GATE_VEC_R2_TO_R1`): `DPL=2`, type `0xCE`, target `RING1_CS:ring1_gate_entry`.
  - `0x90` (`GATE_VEC_R1_TO_R0`): `DPL=1`, type `0xAE`, target `RING0_CS:ring0_gate_entry`.
  - `0x9E` (`GATE_VEC_AI_RET`): `DPL=3`, type `0xEE`, target `RING0_CS:ring0_ai_ret_gate` (captures `RAX`, `RDX`, and `CS & 3` after AI trampoline execution at `CPL=1/2/3`).
  - `0x9F` (`GATE_VEC_R3_EXIT`): `DPL=3`, type `0xEE`, target `RING0_CS:ring0_exit_gate` (`outb $KVM_PORT_DONE` `0xF4` + `hlt`).

#### Privilege-Ring Subsystems

1. **Ring 3 (`CPL=3` — [`rings/ring3/`](rings/ring3/))**:
   - **`ring3_ulib.c`**: Initializes the canary-protected user heap at `0x067000..0x068FFF` (`R3_HEAP_CANARY = 0xC0DEC0DE` in header and footer), sets `fd_bitmap = 0x7U` (3 open FDs: stdin, stdout, ring_ctl), exercises `r3_malloc(128)`, `r3_malloc(256)`, `r3_free(p1)` (leaving `heap_alloc_bytes == 256`), and validates every block canary (`heap_canary_ok == 1`).
   - **Fast `SYSCALL`**: `r3_fast_syscall(1, 0x42)` executes `syscall` into `MSR_LSTAR` (`ring0_syscall_entry` → `SWAPGS` → `ring0_fast_syscall` → `SWAPGS` → `SYSRETQ` to `CS=0x6B`/`SS=0x63`), returning `(cr0 & 0xFFFF) | (free_frames << 32) = 0x8000000033`.
   - **Execution & Fault Modes (`RING_TEST_*`)**:
     - `RING_TEST_EVAL (0)` & `RING_TEST_AI_EXEC (5)`: execute `r3_ulib` + hop `0` (`CPL=3`), `ring3_call_ring2()`, hop `6` (`CPL=3`), and `ring3_exit_done()`. Under `RING_TEST_AI_EXEC`, `mb->ai_req` requests privilege escalation and native machine-code execution (`<= 256 B` at `VMM_AI_EXEC_ADDR`, `<= 128 B` at `VMM_AI_L3_ADDR`).
     - `RING_TEST_ILLEGAL_GATE (1)`: executes `int $0x90` (`DPL=1`) from `CPL=3` → traps `#GP` (vector `13`).
     - `RING_TEST_ILLEGAL_SUPERVISOR_READ (2)`: reads `RINGFS_BASE_ADDR` (`0x040000`, `U=0`) from `CPL=3` → traps `#PF` (vector `14`, `CR2=0x040000`).
     - `RING_TEST_PRIVILEGED_INSN (3)`: executes `cli` from `CPL=3` (`IOPL=0`) → traps `#GP` (vector `13`).
     - `RING_TEST_USER_NX_EXEC (4)`: writes `0xC3` (`ret`) to `RING3_HEAP_ADDR` (`0x067000`, `NX=1`) and calls it → traps `#PF` (vector `14`, `CR2=0x067000`).
   - **7-Hop Traversal**: Records hop `0` (`CPL=3`), triggers `int $0x92`, and records hop `6` (`CPL=3`) on return before `int $0x9F`.

2. **Ring 2 (`CPL=2` — [`rings/ring2/`](rings/ring2/))**:
   - **`ring2_entry.S`**: Restores `SS=DS=ES=RING2_DS` (required on x86-64 inter-ring interrupt where hardware zeros `SS`) and preserves all 15 GPRs before calling `ring2_service()`.
   - **`r2_validate_user_range(0x062000, sizeof(struct ring3_mailbox))`**: Walks `PML4 → PDPT → PD → PT` verifying `P=1 | U=1 | W=1` across every page of the user pointer.
   - **AI Payload Forwarding**: Copies `mb->ai_req` (424B) into `sf->ai_req` on entry and copies `sf->ai_exec` (64B) back into `mb->ai_exec` on unwind.
   - **`RingFS` & 8-Slot LRU `bcache` (`ring2_bcache_fs.c`)**: Runs `dg_fs_quota_gate_c` (op `14`), allocates a 512B block via `r2_alloc_data_block` bitmap, writes/verifies hot cache hit in the 8-slot LRU `bcache` (`bcache_misses=1, bcache_hits=1, bcache_flushes=1`), computes Castagnoli `CRC32C` (`0x82F63B78`), stages **2-phase WAL** (`WAL_PREPARE=1`), transitions to Ring 1 via `int $0x91`, and on unwind performs `WAL_COMMIT=2` + `r2_wal_commit_and_fsck` (`fsck_ok=1`).

3. **Ring 1 (`CPL=1` — [`rings/ring1/`](rings/ring1/))**:
   - **`ring1_capabilities.c`**: Maintains a 16-slot capability table (`R1_CAP_SLOTS=16`) authenticated with keyed 64-bit FNV-1a MAC (`R1_CAP_KEY_LO=0x9E3779B9`, `R1_CAP_KEY_HI=0x7F4A7C15`). Verifies `cap_id=1` (`rights=0x1F`) and attenuates requested rights (`0x0F`) for standard gates; when `sf->ai_req.enabled`, `ring1_cap_escalate_ai(requested_caps)` mints slot 1 (`cap_id=2`, `epoch=2`, keyed FNV-MAC) and records `sf->ai_exec.cap_minted_rights`.
   - **`ring1_sched_vm.c`**: Tracks `struct r1_tcb` (`pid=1001`, `quantum_rem=16` → `15`, RDTSC residency) and scans all 512 PTEs in `PT_ADDR` (`ring1_audit_page_tables`), counting `pte_guard_pages` (`328`–`329` unmapped `P=0` pages), confirming `pte_wx_violations == 0` (no `W=1 && NX=0` page), and computing `mmu_layout_digest`.
   - **`ring1_supervisor.c`**: Evaluates `dg_ring_transition_c` (op `15`) for `2→1` (`0x91`) and `1→0` (`0x90`), signs `ring1_policy_digest`, records hop `2` (`CPL=1`), calls `int $0x90`, and records hop `4` (`CPL=1`) on unwind.

4. **Ring 0 (`CPL=0` — [`rings/ring0/`](rings/ring0/))**:
   - **`ring0_kernel.c` & `ring0_entry.S`**: Initializes `MSR_GS_BASE=0`, `MSR_KERNEL_GS_BASE=0x00D000`, `MSR_STAR` with `((USER32_DUMMY_CS | 3U) << 48) | (RING0_CS << 32)` (`0x5B` in bits 63:48 so `SYSRETQ` loads `SS=0x63` `RPL=3` matching `CS=0x6B` `RPL=3` across subsequent `int $0x92 -> iretq`), `MSR_LSTAR`, `MSR_SFMASK=0x4700`, enables `EFER.SCE`, and initializes the 128-frame PMM.
   - **`ring0_pmm_mmu.c`**: Acquires `ring0_irqsave_lock` (`pushfq; cli;` + ticket spinlock), exercises `ring0_pmm_alloc_frame` (`0x080000`), maps `VMM_DYN_BASE` (`0x100000`) `W=1, NX=1` (`invlpg` #1), remaps read-only `W=0, NX=1` (`invlpg` #2), executes `ring0_test_wp_write` under `CR0.WP=1` which triggers `#PF(14)` caught by `__ex_table` (`ring0_try_extable` increments `wp_extable_caught` and patches `RIP` to fixup label `2:`), unmaps `0x100000` (`invlpg` #3), and frees the frame back to PMM (`pmm_free_frames == 128`).
   - **Native AI Execution (`ring0_service` + `ring0_exec_at_cpl`)**: When `sf->ai_req.enabled`, allocates a PMM frame, maps `VMM_AI_EXEC_ADDR` (`0x102000`) `W=1, NX=1` (`U=1` iff `target_cpl==3`), copies `code`, writes the 7-byte trampoline at `0x102F00` (`E8 FB F0 FF FF` = `call 0x102000`; `CD 9E` = `int $0x9E`), remaps strictly `W=0, NX=0` (`R-X`) + `INVLPG`, and calls `ring0_exec_at_cpl()`. At `target_cpl == 0`, calls `0x102000` directly at `CPL=0`; at `target_cpl` in `{1, 2, 3}`, drops via `iretq` to the target ring stack (`0x026800` / `0x036800` / `0x065800`) and returns via `GATE_VEC_AI_RET` (`0x9E`) capturing `ret_rax`, `ret_rdx`, `executed_at_cpl`, and `exec_tsc_cycles`, then unmaps and frees the PMM frame.
   - **Parity & Hardware Seal (`ring0_hw_audit.c`)**: Evaluates `dg_dispatch_c` and `dg_dispatch_asm` (`asm_parity == 1`), computes 16-word `ring0_receipt_hash`, seals receipt + `CR0 ^ CR3 ^ EFER` using x86 `crc32q` (`CPUID.1:ECX[20]`, with Castagnoli fallback), and records hop `3` (`CPL=0`).

---

### L3: Hardware Nested Virtualization (AMD-V SVM `VMRUN` + 4-Level `NPT`)

Executed by `nested_svm_execute()` ([`rings/ring0/nested_svm.c`](rings/ring0/nested_svm.c)) and `svm_launch_l3(guest_vmcb_pa, host_vmcb_pa)` ([`rings/ring0/ring0_entry.S`](rings/ring0/ring0_entry.S)):

1. Verifies CPUID `0x80000001:ECX[2]` (`SVM`), checks `MSR_VM_CR` (`0xC0010114`) bit 4 (`VM_CR_SVMDIS == 0`), queries `0x8000000A` (`max_asid >= 2`, `NPT` bit 0), and ensures `MSR_EFER.SVME` (bit 12) is enabled.
2. Saves `MSR_KERNEL_GS_BASE`, zeros `VM_HSAVE_ADDR` (`0x007000`), and writes `MSR_VM_HSAVE_PA` (`0xC0010117`).
3. Configures the 4 KiB `VMCB` at `0x008000`:
   - **Control Area (`+0x000`)**: intercepts `VMRUN | VMMCALL` (`+0x010 = 0x3`), `guest_asid = 1` (`+0x058`), `tlb_control = 1` (`+0x05C`), `NP_ENABLE = 1` (`+0x090`), and `nested_cr3 = NPT_PML4_ADDR` (`0x009000` at `+0x0B0`).
   - **Save Area (`+0x400`)**: 64-bit `CPL=0` long mode (`EFER = SVME|LME|LMA|NXE|SCE`, `CR4 = PAE|PGE`, `CR3 = 0x001000`, `CR0 = 0x80010033`), `GDTR` limit `GDT_LIMIT` (`0x6F`), `RIP = l3_guest_entry` (`0x070000`), `RSP = 0x074000`, `RAX = ring0_receipt_hash`, `G_PAT = 0x0007040600070406`.
4. Allocates a temporary PMM `host_vmcb` frame, executes `vmsave %host; vmload %guest; vmrun %guest; vmsave %guest; vmload %host`, reloads `gdtr_desc` (`GDT_LIMIT = 0x6F`), frees `host_vmcb`, and restores `MSR_KERNEL_GS_BASE`.
5. **L3 Guest (`l3_guest_entry` at `0x070000`)**: Reads `RDTSC`, mixes `input_seed` (`RAX`) with `"L3VMRUN!"` (`0x4C33564D52554E21`) and FNV prime `0x100000001b3`, writes `struct l3_nested_mailbox` (`magic = 0x4C334D42`, `executed = 1`) at `0x071000`, and executes `vmmcall` (`#VMEXIT 0x81`).
6. **AI Nested L3 Execution (`nested_svm_execute_ai`)**: When `sf->ai_req.run_l3_payload` is set, maps `VMM_AI_L3_ADDR` (`0x075000`) `W=1, NX=1`, copies `l3_code` (`<= 128 B`), builds a wrapper at `0x075F00` (`movabs ret_rax, %rdi; movabs initial_rsi, %rsi; call 0x075000; movq %rax, 24(%r9); movl $1, 4(%r9); vmmcall`), remaps `0x075000` strictly `W=0, NX=0` (`R-X`) + `INVLPG`, launches L3 via `svm_launch_l3` with `VMCB.save.rip = 0x075F00`, and records `l3_ai_executed = 1`, `l3_vmexit_code = 129`, and `l3_ret_rax`.

---

## 2. Modular Repository Layout & Build Targets

```text
linux-kvm-ai-api/
├── Kbuild                             # Out-of-tree Linux Kbuild rules for kernel_decision_gates.ko
├── Makefile                           # Unified build: kmod, kvm-rings, tools, preflight, test, clean
├── config/
│   └── server.example.json            # Target Debian 13 + Nested KVM deployment template
├── include/
│   ├── core/decision_gates.h          # 17 pure C scalar decision gates + FNV-1a + ASM prototypes
│   ├── rings/ring_abi.h               # L2/L3 memory map, selectors, IDT vectors, telemetry structs
│   └── uapi/gate_uapi.h               # v1 (64B), v2 (128B), mm/nested/ring0_hw, SPSC ring & ioctls
├── kernel/
│   ├── core/gate_main.c               # /dev/kernel_decision_gates miscdevice & v1/v2 dispatch
│   ├── arch/x86/
│   │   ├── decision_gates_asm.S       # IBT/RETHUNK/SLS/OBJTOOL-compliant x86-64 ASM (ops 1..17)
│   │   ├── ring0_hw.c / ring0_hw.h    # CR0/CR4/EFER/PAT/GDT/IDT/TR, per-CPU counters, 16-page check
│   ├── mm/gate_mm.c / gate_mm.h       # kmem_cache slabs, 64 KiB order-4 SPSC mmap ring, audit ring
│   └── fs/kvmaifs.c / kvmaifs.h       # /sys/kernel/kvmaifs VFS (magic 0x4B564149)
├── rings/
│   ├── linker.ld                      # Identity-mapped ELF64 linker script (0x010000..0x071000)
│   ├── ring0/                         # ring0_entry.S, ring0_kernel.c, ring0_pmm_mmu.c, ring0_hw_audit.c, nested_svm.c
│   ├── ring1/                         # ring1_entry.S, ring1_capabilities.c, ring1_sched_vm.c, ring1_supervisor.c
│   ├── ring2/                         # ring2_entry.S, ring2_bcache_fs.c, ring2_io_fs.c
│   └── ring3/                         # ring3_entry.S, ring3_ulib.c, ring3_user.c
├── kvm/
│   ├── kvm_mmu.c / kvm_mmu.h          # L2 4-level CR3 tables, L2->L3 4-level NPT, GDT & 64-bit TSS
│   ├── kvm_preflight.py               # Mandatory /dev/kvm API v12 + VM + nested virt preflight
│   └── kvm_ring_runner.c              # Userspace /dev/kvm VMM (`eval` & `verify-isolation`)
├── ai/
│   ├── kernel_client.py               # Python ioctl, mmap ring batching, kvmaifs & kvm-4ring client
│   └── fireworks_bridge.py            # Hardware-gated Fireworks AI / DeepSeek advisory bridge
├── tests/
│   ├── test_gates_unit.c              # 8,576 C vs x86-64 ASM targeted + fuzz checks + FNV-1a
│   └── test_full_stack.py             # End-to-end ABI, preflight, kmod, kvmaifs, KVM & bridge suite
└── scripts/
    └── remote_deploy_verify.sh        # Idempotent build, insmod, mount & full verification script
```

### `Makefile` Targets

| Target | Command | Description |
|---|---|---|
| `all` | `make all` | Builds `kmod`, `kvm-rings`, and `tools` (default target). |
| `kmod` | `make kmod` | Compiles `kernel_decision_gates.ko` via `$(MAKE) -C $(KDIR) M=$(CURDIR) modules`. |
| `kvm-rings` | `make kvm-rings` | Links freestanding 4-ring + L3 guest into `build/rings_firmware.elf` and extracts `build/rings_firmware.bin`. |
| `tools` | `make tools` | Compiles `build/kvm_ring_runner` and `build/test_gates_unit`. |
| `preflight` | `make preflight` | Runs `python3 kvm/kvm_preflight.py` (enforces `/dev/kvm` availability). |
| `test` | `make test` | Builds `kvm-rings` + `tools`, runs `./build/test_gates_unit` and `python3 tests/test_full_stack.py`. |
| `clean` | `make clean` | Removes `build/` and cleans kernel module build artifacts if `$(KDIR)` exists. |

---

## 3. All 18 Scalar Decision Gates (`0..17`) & Binary ABI Layouts

### Operations Table (`enum dg_operation`, `include/uapi/gate_uapi.h`)

| ID | CLI / `kvmaifs` Name | `argc` | C Function (`include/core/decision_gates.h`) | Outputs (`out[0..3]`) / Semantics |
|---|---|---|---|---|
| `0` | `info` | `0` | `DG_OP_INFO` | `v1`: `[1, 17, 0, 0]`; `v2`: `[2, 17, 0x7F (features), 18]`; KVM L2: `[2, 17, 0x33, CPL]`. |
| `1` | `build-queue` | `5` | `dg_build_queue_c` | `(expected, present, changed, attempted, verified)` → `[missing, dirty, all_clean, first_lane_or_32]`. |
| `2` | `output-span` | `5` | `dg_output_span_c` | `(bytes, start, width, token, length)` → `[token, token+length, 0, 0]` bounded by `120000`/`4096`/`512`, or `0`. |
| `3` | `workflow-admission` | `3` | `dg_workflow_admission_c` | `(flags, candidates, technical)` → `1` (`BOUNDARY`), `2` (`PROGRESS`), or `0`. |
| `4` | `approved-plan` | `1` | `dg_approved_plan_c` | `(flags)` → `0`, `2` (`RETAIN`), or `3` (`RETAIN \| REQUIRE`). |
| `5` | `research-cycle` | `4` | `dg_research_cycle_c` | `(flags, attempts, expected, observed)` → packed 64-bit `[pending \| (pop_obs<<16), pop_pend \| (schedule<<16)]` (`OFF..CHECKPOINT`), or `0xFFFFFFFF`. |
| `6` | `validation-admission` | `2` | `dg_validation_admission_c` | `(flags, refs)` → `0`, `3` (`SOURCES \| WAIT`), `1` (`SOURCES`), or `5` (`SOURCES \| IMPLEMENT`). |
| `7` | `validation-cycle` | `7` | `dg_validation_cycle_c` | `(flags, expected, present, read, verified, cmds, stall)` → `0..6` (`MISSING`, `PLAN`, `READ`, `VERIFY`, `HOLD`, `READY`). |
| `8` | `fork-plan` | `1` | `dg_fork_plan_c` | `(flags)` → `0`, `1` (`PREVIEW`), `2` (`APPROVE`), `3` (`PREVIEW \| APPROVE`), or `0xFFFFFFFF`. |
| `9` | `release-route` | `1` | `dg_release_route_c` | `(flags)` → `0` (`NONE`), `1` (`MEASURE`), `2` (`OFFER`), or `0xFFFFFFFF`. |
| `10` | `effort-gate` | `5` | `dg_effort_gate_c` | `(flags, attempts, admitted, stagnant, limit)` → bitmask `1` (`COMPUTE`) \| `2` (`STOP`). |
| `11` | `workflow-view` | `4` | `dg_workflow_view_c` | `(opcode, facts, total, limit)` → `[valid, view_flags, left_or_total, right_split]`. |
| `12` | `workflow-interval` | `4` | `dg_workflow_interval_c` | `(kind, a, b, limit)` → `[lo, hi, 0, 0]` normalized & clamped, or `[0, 0, 0, 0]`. |
| `13` | `mm-pressure` | `5` | `dg_mm_pressure_c` | `(total_pages, free_pages, slab_pages, dirty_pages, flags)` → `[tier (0..3), reclaim_pages, admit, headroom_pages]` (`0xFFFFFFFF` on invalid). |
| `14` | `fs-quota-gate` | `6` | `dg_fs_quota_gate_c` | `(fs_flags, inodes_used, inodes_max, blocks_used, blocks_max, req_blocks)` → `[verdict (0..5), rem_i, rem_b, post_b]`. |
| `15` | `ring-transition` | `4` | `dg_ring_transition_c` | `(from_cpl, to_cpl, vector, page_flags)` → `0` (denied), `1` (`R3->R2 0x92`), `2` (`R2->R1 0x91`), `3` (`R1->R0 0x90`), `4` (`R3->R0 0x80/0x9F`), `5` (`IRET 0xCF`); rejects `W^X` (`0xA`) or user-exec/kernel conflict. |
| `16` | `ai-context-budget` | `4` | `dg_ai_context_budget_c` | `(flags, prompt_tokens, max_out_tokens, latency_ms)` → `[admitted, tier (0..3), clamped_out (<=32768), avail_remaining]` against `DG_AI_CTX_MAX = 1048576`. |
| `17` | `nested-virt-gate` | `5` | `dg_nested_virt_gate_c` | `(virt_flags, max_asid, nested_depth, npt_pages, vmexit_budget)` → `[mode (0..3), admitted, max_asid-1, clamped_exits (<=4096)]` (`DG_NESTED_MAX_DEPTH=3`, `DG_NESTED_MIN_NPT_PAGES=4`). |

### Binary ABI Structs & `ioctl` Numbers (`include/uapi/gate_uapi.h`)

- **IOCTL Commands**:
  - `DG_IOCTL_EVAL`: `_IOWR('L', 0x40, struct dg_gate_request)`
  - `DG_IOCTL_EVAL_V2`: `_IOWR('L', 0x41, struct dg_gate_request_v2)`
  - `DG_IOCTL_MM_INFO`: `_IOR('L', 0x42, struct dg_mm_info)`
  - `DG_IOCTL_RING_KICK`: `_IOWR('L', 0x43, __u32)`
  - `DG_IOCTL_NESTED_INFO`: `_IOR('L', 0x44, struct dg_nested_info)`
  - `DG_IOCTL_RING0_HW`: `_IOR('L', 0x45, struct dg_ring0_hw_info)`
  - `DG_IOCTL_AI_POLICY`: `_IOWR('L', 0x46, struct dg_ai_policy)`

- **Flags & Status Bits**:
  - Request v2 / Slot `flags`: `DG_REQ_FLAG_VERIFY_ASM` (`0x1`), `DG_REQ_FLAG_RECORD_AUDIT` (`0x2`).
  - Policy commands: `DG_AI_POLICY_READ` (`0`), `DG_AI_POLICY_WRITE` (`1`).
  - Reply `status`: `DG_STATUS_OK` (`0x1`), `DG_STATUS_ASM_PARITY` (`0x2`), `DG_STATUS_AUDIT_LOGGED` (`0x4`), `DG_STATUS_NESTED_CAPABLE` (`0x8`).
  - Feature mask (`0x7F`): `DG_FEAT_SCALAR_V1` (`0x01`) | `DG_FEAT_ASM_X86_64` (`0x02`) | `DG_FEAT_MMAP_SPSC_RING` (`0x04`) | `DG_FEAT_KVMAIFS` (`0x08`) | `DG_FEAT_EXTENDED_GATES` (`0x10`) | `DG_FEAT_NESTED_VIRT` (`0x20`) | `DG_FEAT_AI_AUTONOMOUS` (`0x40`).
  - `virt_flags`: `DG_VIRT_HYPERVISOR` (`0x01`), `DG_VIRT_SVM` (`0x02`), `DG_VIRT_VMX` (`0x04`), `DG_VIRT_NPT_EPT` (`0x08`), `DG_VIRT_NRIPS` (`0x10`), `DG_VIRT_VMMCALL` (`0x20`).

- **Fixed-Width Struct Layouts (Zero Pointers, Zero Arch-Dependent Padding)**:

| Struct | Size | Python `struct.Struct` | Field Layout |
|---|---|---|---|
| `dg_gate_request` | `64 B` | `=16I` | `abi`, `op`, `args[8]`, `out[4]`, `cpl`, `reserved` |
| `dg_gate_request_v2` | `128 B` | `=22I5Q` | `abi`, `op`, `flags`, `inode_hint`, `args[8]`, `out[4]`, `asm_out[4]`, `cpl`, `status`, `tsc_cycles`, `receipt_hash`, `session_seq`, `reserved[2]` |
| `dg_mm_info` | `64 B` | `=2I7Q` | `abi`, `shm_order`, `shm_bytes`, `active_sessions`, `total_alloc_pages`, `slab_session_objs`, `slab_audit_objs`, `ring_submissions`, `reserved` |
| `dg_nested_info` | `64 B` | `=4I16s16s2Q` | `abi`, `virt_flags`, `max_asid`, `cpl`, `hv_signature[16]`, `cpu_vendor[16]`, `efer_snapshot`, `reserved` |
| `dg_ring0_hw_info` | `128 B` | `=4I4Q2I2Q2I6Q` | `abi`, `cpu_id`, `cpl`, `tr_selector`, `cr0`, `cr4`, `efer`, `pat_msr`, `gdtr_limit`, `idtr_limit`, `shm_pfn_base`, `shm_pte_flags`, `shm_pages_verified`, `irqs_enabled`, `tsc_khz_est`, `percpu_evals`, `reserved[4]` |
| `dg_ai_policy` | `64 B` | `=6I5Q` | `abi`, `cmd`, `authority_mask`, `escalated_cpl`, `cap_rights`, `gate_override_op`, `policy_seq`, `ai_model_tag`, `last_exec_rax`, `last_mutation_tsc`, `reserved` |
| `dg_shm_slot` | `80 B` | `=16I2Q` | `op`, `flags`, `args[8]`, `out[4]`, `cpl`, `status`, `tsc_cycles`, `receipt_hash` |
| `dg_shm_ring` | `5184 B` (`<= 64 KiB`) | `=4I6Q` hdr (`64B`) + `64 * 80B` | `magic` (`0x4B564D41`), `capacity` (`64`), `head`, `tail`, `produced_total`, `consumed_total`, `last_tsc`, `reserved[3]`, `slots[64]` |
| `ai_exec_request` (L2/L3) | `424 B` | — | `enabled`, `target_cpl`, `requested_caps`, `run_l3_payload`, `code_len`, `l3_code_len`, `initial_rdi`, `initial_rsi`, `code[256]`, `l3_code[128]` |
| `ai_exec_telemetry` (L2/L3) | `64 B` | — | `executed`, `escalated_from_cpl`, `executed_at_cpl`, `cap_minted_rights`, `ret_rax`, `ret_rdx`, `exec_tsc_cycles`, `exec_va`, `l3_ai_executed`, `l3_vmexit_code`, `l3_ret_rax` |

---

## 4. Concrete Input / Output (`Girdi / Çıktı`) Workflows

> [!NOTE]
> The Input / Output (`Girdi / Çıktı`) transcripts below come from live end-to-end verification on `sandbox-01` (Debian 13, Linux `6.12.43+deb13-amd64`, AMD EPYC-Milan, `kvm_amd nested=1 npt=Y`). Every deterministic kernel field (`out`, `asm_out`, `c_out`, `decoded`, `cpl_hops`, `fault_vector`, `fault_cr2`, `r0..r3` policy/MMU counters, and ABI sizes) is invariant across runs, while cycle/PFN/digest fields reflect the live `sandbox-01` run.

---

### Workflow 1: KVM Hardware Preflight (`kvm/kvm_preflight.py`)

#### Input / Girdi
```sh
python3 kvm/kvm_preflight.py --server config/server.example.json
```

#### Output / Çıktı
```json
{
  "observed": {
    "hostname": "sandbox-01",
    "os": "Debian GNU/Linux 13 (trixie)",
    "architecture": "x86_64",
    "kernel_release": "6.12.43+deb13-amd64",
    "logical_cpu_count": 2,
    "process_cpu_affinity_count": 2,
    "memory": {
      "MemTotal_KiB": 4015920,
      "MemAvailable_KiB": 3517032
    }
  },
  "declared": {
    "hostname": "sandbox-01.example.net",
    "provider_status": "Running",
    "region": "Frankfurt",
    "datacenter": "MC4",
    "os": "Debian 13",
    "architecture_required": "x86_64",
    "vcpu_allocated": 2,
    "ram_gib_allocated": 4,
    "ipv4": null,
    "ipv6": null,
    "console_url": null,
    "kvm_required": true,
    "nested_virtualization_required_if_vps": true,
    "panel_snapshot": {
      "uptime": "12 h 18 min",
      "cpu_percent": 4,
      "memory_used_gib": 3.0,
      "network_down_kbit_s": 107,
      "network_up_kbit_s": 0,
      "disk_read_bytes_s": 0,
      "disk_write_bytes_s": 0,
      "chart_window_seconds": 60
    },
    "kvm_required_state": "enabled",
    "kvm_software_fallback": false
  },
  "kvm": {
    "device": "/dev/kvm",
    "api_version": 12,
    "vm_creation": "available",
    "status": "available",
    "kvm_amd_nested": "1",
    "kvm_intel_nested": null,
    "nested_enabled": true,
    "cpu_virt_flags": [
      "hypervisor",
      "npt",
      "svm",
      "vmmcall"
    ]
  }
}
```

---

### Workflow 2: Host Ring-0 Client (`ai/kernel_client.py`)

#### 2a. `v2` — ABI v2 Evaluation with C/ASM Parity & Audit

**Input / Girdi**
```sh
python3 ai/kernel_client.py v2 research-cycle 0x001 0 0x003 0x001
```

**Output / Çıktı**
```json
{
  "abi": 2,
  "op": 5,
  "operation": "research-cycle",
  "out": [65538, 100925441, 0, 0],
  "words": [65538, 100925441, 0, 0],
  "asm_out": [65538, 100925441, 0, 0],
  "asm_parity": true,
  "tsc_cycles": 184,
  "receipt_hash": 12894021931048291457,
  "session_seq": 1,
  "cpl": 0,
  "status": 15,
  "audit_logged": true,
  "nested_capable": true,
  "decoded": {
    "phase": "DRAFT",
    "pending_mask": 2,
    "observed_count": 1,
    "pending_count": 1,
    "next_lane_1_based": 0,
    "remaining_attempts": 3
  }
}
```

#### 2b. `ring0-hw` — Live Host Ring-0 Control Registers & 16-Page SPSC Verification

**Input / Girdi**
```sh
python3 ai/kernel_client.py ring0-hw
```

**Output / Çıktı**
```json
{
  "abi": 2,
  "cpu_id": 1,
  "cpl": 0,
  "tr_selector": 64,
  "cr0": 2147811379,
  "cr0_flags": ["PE", "MP", "ET", "NE", "WP", "AM", "PG"],
  "cr4": 7802608,
  "cr4_flags": ["PAE", "PGE", "UMIP", "FSGSBASE", "OSXSAVE", "SMEP", "SMAP"],
  "efer": 7425,
  "efer_flags": ["SCE", "LME", "LMA", "NXE", "SVME"],
  "pat_msr": 290206224317088006,
  "gdtr_limit": 127,
  "idtr_limit": 4095,
  "shm_pfn_base": 1090864,
  "shm_pte_flags": 9223372036854776163,
  "shm_pages_verified": 16,
  "irqs_enabled": true,
  "tsc_khz_est": 1999998,
  "percpu_evals": 3
}
```

#### 2c. `nested-info` — Host Ring-0 CPUID & `MSR_EFER` Virtualization Snapshot

**Input / Girdi**
```sh
python3 ai/kernel_client.py nested-info
```

**Output / Çıktı**
```json
{
  "abi": 2,
  "virt_flags": 59,
  "hypervisor": true,
  "svm": true,
  "vmx": false,
  "npt_ept": true,
  "nrips": true,
  "vmmcall": true,
  "max_asid": 16,
  "cpl": 0,
  "hv_signature": "KVMKVMKVM",
  "cpu_vendor": "AuthenticAMD",
  "efer_snapshot": 7425,
  "svme_enabled": true
}
```

#### 2d. `ring-batch` — Zero-Copy 64 KiB `mmap` SPSC Ring Batching (`DG_IOCTL_RING_KICK`)

**Input / Girdi**
```sh
python3 ai/kernel_client.py ring-batch
```
*(Submits default 4-gate batch: `research-cycle`, `mm-pressure`, `fs-quota-gate`, `ai-context-budget` — or pass `--item op:a0,a1,...` / `--json '[...]'`.)*

**Output / Çıktı**
```json
[
  {
    "op": 5,
    "operation": "research-cycle",
    "out": [65538, 100925441, 0, 0],
    "words": [65538, 100925441, 0, 0],
    "cpl": 0,
    "status": 15,
    "asm_parity": true,
    "audit_logged": true,
    "tsc_cycles": 142,
    "receipt_hash": 12894021931048291457,
    "decoded": {
      "phase": "DRAFT",
      "pending_mask": 2,
      "observed_count": 1,
      "pending_count": 1,
      "next_lane_1_based": 0,
      "remaining_attempts": 3
    }
  },
  {
    "op": 13,
    "operation": "mm-pressure",
    "out": [0, 16, 1, 448],
    "words": [0, 16, 1, 448],
    "cpl": 0,
    "status": 15,
    "asm_parity": true,
    "audit_logged": true,
    "tsc_cycles": 96,
    "receipt_hash": 8712948201938471203,
    "decoded": {
      "valid": true,
      "tier_id": 0,
      "tier": "NORMAL",
      "reclaim_pages": 16,
      "admit": true,
      "headroom_pages": 448
    }
  },
  {
    "op": 14,
    "operation": "fs-quota-gate",
    "out": [5, 54, 924, 908],
    "words": [5, 54, 924, 908],
    "cpl": 0,
    "status": 15,
    "asm_parity": true,
    "audit_logged": true,
    "tsc_cycles": 104,
    "receipt_hash": 4910293847102938411,
    "decoded": {
      "valid": true,
      "verdict_id": 5,
      "verdict": "ADMITTED",
      "admitted": true,
      "remaining_inodes": 54,
      "remaining_blocks": 924,
      "post_blocks": 908
    }
  },
  {
    "op": 16,
    "operation": "ai-context-budget",
    "out": [1, 0, 2048, 1046016],
    "words": [1, 0, 2048, 1046016],
    "cpl": 0,
    "status": 15,
    "asm_parity": true,
    "audit_logged": true,
    "tsc_cycles": 92,
    "receipt_hash": 11029384756102938472,
    "decoded": {
      "valid": true,
      "admitted": true,
      "tier": 0,
      "reasoning_effort": "low",
      "max_tokens": 2048,
      "available_tokens_remaining": 1046016
    }
  }
]
```

#### 2e. `ai-policy` — Read / Mutate Ring-0 `DG_IOCTL_AI_POLICY`

**Input / Girdi**
```sh
python3 ai/kernel_client.py ai-policy
# Or mutate Ring-0 policy state:
# python3 ai/kernel_client.py ai-policy --set --authority-mask 0xffffffff --escalated-cpl 0 --cap-rights 0xffffffff --gate-override-op 17
```

**Output / Çıktı** *(observed on `sandbox-01` after live autonomous turn)*
```json
{
  "abi": 2,
  "cmd": 0,
  "authority_mask": 4294967295,
  "escalated_cpl": 0,
  "cap_rights": 4294967295,
  "gate_override_op": 17,
  "policy_seq": 11,
  "ai_model_tag": 1146312244,
  "last_exec_rax": 2147549235,
  "last_mutation_tsc": 138885480422940
}
```

---

### Workflow 3: `kvmaifs` Kernel VFS (`/sys/kernel/kvmaifs`)

#### Input / Girdi
```sh
sudo insmod ./kernel_decision_gates.ko
sudo mount -t kvmaifs none /sys/kernel/kvmaifs

cat /sys/kernel/kvmaifs/status
cat /sys/kernel/kvmaifs/ai_policy
cat /sys/kernel/kvmaifs/mm_stats
cat /sys/kernel/kvmaifs/nested_virt
cat /sys/kernel/kvmaifs/ring0_hw
cat /sys/kernel/kvmaifs/ring_topology
cat /sys/kernel/kvmaifs/audit_ring
cat /sys/kernel/kvmaifs/gates

# CAP_SYS_ADMIN-gated control & policy writes:
echo "0xff,0,0xff" | sudo tee /sys/kernel/kvmaifs/ai_policy
echo reset | sudo tee /sys/kernel/kvmaifs/ai_policy
echo reset_stats | sudo tee /sys/kernel/kvmaifs/control
echo clear_audit | sudo tee /sys/kernel/kvmaifs/control
echo clear_ai_policy | sudo tee /sys/kernel/kvmaifs/control
```

#### Output / Çıktı

- **`/sys/kernel/kvmaifs/status`**:
```text
module: kernel_decision_gates
abi_v1: 1
abi_v2: 2
op_count: 18
ring0_cpl: 0
features_hex: 0x0000007f
features: scalar_v1 asm_x86_64 mmap_spsc_ring kvmaifs extended_gates nested_virt ai_autonomous
total_evals: 96
cpu_vendor: AuthenticAMD
hv_signature: KVMKVMKVM
kvm_guest: yes
nested_capable: yes
virt_flags: 0x0000003b
```

- **`/sys/kernel/kvmaifs/ai_policy`**:
```text
abi: 2
authority_mask: 0xffffffff
escalated_cpl: 0
cap_rights: 0xffffffff
gate_override_op: 17
policy_seq: 11
ai_model_tag: 0x0000000044535634
last_exec_rax: 0x0000000080010033
last_mutation_tsc: 138885480422940
```

- **`/sys/kernel/kvmaifs/mm_stats`**:
```text
abi: 2
slab_session_cache: kvmai_session_cache (obj_size=24)
slab_audit_cache: kvmai_audit_cache (obj_size=56, capacity=256)
shm_order: 4
shm_bytes: 65536
shm_slots: 64
active_sessions: 0
total_alloc_pages: 0
slab_session_objs: 0
slab_audit_objs: 33
ring_submissions: 6
total_evals: 35
```

- **`/sys/kernel/kvmaifs/nested_virt`**:
```text
abi: 2
cpl: 0
cpu_vendor: AuthenticAMD
hv_signature: KVMKVMKVM
virt_flags: 0x0000003b
hypervisor: 1
svm: 1
vmx: 0
npt_ept: 1
nrips: 1
vmmcall: 1
max_asid: 16
msr_efer: 0x0000000000001d01
```

- **`/sys/kernel/kvmaifs/ring0_hw`**:
```text
abi: 2
cpu_id: 0
cpl: 0
tr_selector: 0x0040
gdtr_limit: 0x007f
idtr_limit: 0x0fff
cr0: 0x0000000080050033 [PE MP ET NE WP AM PG]
cr4: 0x0000000000770ef0 [PAE PGE UMIP FSGSBASE OSXSAVE SMEP SMAP]
efer: 0x0000000000001d01 [SCE LME LMA NXE SVME]
pat_msr: 0x0407050600070106
shm_pte_flags: 0x8000000000000163
irqs_enabled: 1
tsc_khz_est: 1999998
current_cpu_evals: 32
percpu_evals_cpu0: 32
percpu_evals_cpu1: 3
```

- **`/sys/kernel/kvmaifs/ring_topology`**:
```text
host_ring0: /dev/kernel_decision_gates (CPL=0, C + x86_64 ASM parity, 64KiB SPSC mmap ring)
host_vfs: /sys/kernel/kvmaifs (magic=0x4B564149, kmem_cache session+audit)
kvm_l2_ring3: CPL=3 user_mailbox@0x062000 -> int 0x92 -> CPL=2
kvm_l2_ring2: CPL=2 ringfs@0x040000 quota+journal -> int 0x91 -> CPL=1
kvm_l2_ring1: CPL=1 supervisor@0x050000 policy -> int 0x90 -> CPL=0
kvm_l2_ring0: CPL=0 dg_dispatch_c + dg_dispatch_asm + SVM VMRUN -> L3
kvm_l3_nested: L3@0x070000 mailbox@0x071000 -> VMMCALL #VMEXIT(0x81) -> L2 Ring 0
```

- **`/sys/kernel/kvmaifs/audit_ring`**:
```text
# seq	op	cpl	inode	status	parity	tsc_cycles	receipt_hash	out0	out1	out2	out3
1	5	0	1	0xf	1	184	0xb2f1a4d098c1e401	0x10002	0x6040001	0x0	0x0
```

- **`/sys/kernel/kvmaifs/gates`**:
```text
# id	argc	name
0	0	info
1	5	build-queue
2	5	output-span
3	3	workflow-admission
4	1	approved-plan
5	4	research-cycle
6	2	validation-admission
7	7	validation-cycle
8	1	fork-plan
9	1	release-route
10	5	effort-gate
11	4	workflow-view
12	4	workflow-interval
13	5	mm-pressure
14	6	fs-quota-gate
15	4	ring-transition
16	4	ai-context-budget
17	5	nested-virt-gate
```

- **`/sys/kernel/kvmaifs/control`** (`read` shows `commands: reset_stats clear_audit clear_ai_policy`; non-root `write` returns `-EPERM`).

---

### Workflow 4: 4-Ring KVM + L3 Nested VMRUN (`kvm_ring_runner eval` & `exec-ai`)

#### 4a. `eval` — 7-Hop Ring Traversal + C/ASM Parity + L3 Nested `VMRUN`

**Input / Girdi**
```sh
./build/kvm_ring_runner eval 5 0x001 0 0x003 0x001
```

#### Output / Çıktı
```json
{
  "op": 5,
  "status": 11,
  "faulted": false,
  "cpl_hops": [3, 2, 1, 0, 1, 2, 3],
  "hops": [
    {"step": 0, "cpl": 3, "rsp": "0x65fd0", "tsc": 2625000},
    {"step": 1, "cpl": 2, "rsp": "0x36f00", "tsc": 2648840},
    {"step": 2, "cpl": 1, "rsp": "0x26ee0", "tsc": 2666600},
    {"step": 3, "cpl": 0, "rsp": "0x18e30", "tsc": 2667000},
    {"step": 4, "cpl": 1, "rsp": "0x26ee0", "tsc": 5463100},
    {"step": 5, "cpl": 2, "rsp": "0x36f00", "tsc": 5917760},
    {"step": 6, "cpl": 3, "rsp": "0x65fd0", "tsc": 6162740}
  ],
  "cr3": "0x1000",
  "c_out": [65538, 100925441, 0, 0],
  "asm_out": [65538, 100925441, 0, 0],
  "asm_parity": 1,
  "ring2_quota_rem": 30,
  "ringfs_tx_seq": 1,
  "ring1_policy_digest": "0xe806fd82f1e51b8c",
  "ring0_receipt_hash": "0x6e4165e400730c36",
  "r0": {
    "cr0": "0x80010033",
    "cr3": "0x1000",
    "cr4": "0xa0",
    "efer": "0xd01",
    "gs_percpu_base": "0xd000",
    "ist1_rsp": "0x1c000",
    "gdtr_limit": 111,
    "idtr_limit": 4095,
    "tr_sel": 72,
    "pmm_total_frames": 128,
    "pmm_free_frames": 128,
    "tlb_invlpg_count": 3,
    "wp_extable_caught": 1,
    "spinlock_acquires": 1,
    "crc32c_hw_seal": "0x00000000a732ee98"
  },
  "r1": {
    "cap_id": 1,
    "cap_rights": 15,
    "cap_verified": 1,
    "tcb_pid": 1001,
    "tcb_quantum_rem": 15,
    "pte_scanned": 512,
    "pte_wx_violations": 0,
    "pte_guard_pages": 329,
    "mmu_layout_digest": "0xcf7257295232f209"
  },
  "r2": {
    "user_ptr_checked": 1,
    "bcache_hits": 1,
    "bcache_misses": 1,
    "bcache_flushes": 1,
    "wal_state": 2,
    "alloc_block_no": 1,
    "block_crc32c": "0x3c60f5f0",
    "fsck_ok": 1
  },
  "r3": {
    "heap_alloc_bytes": 256,
    "heap_canary_ok": 1,
    "open_fds": 3,
    "syscall_fast_ok": 1,
    "syscall_fast_ret": "0x8000000033",
    "syscall_fast_tsc": 460
  },
  "nested_l3": {
    "nested_executed": 1,
    "virt_vendor": 1,
    "npt_enabled": 1,
    "guest_asid": 1,
    "vmexit_code": 129,
    "vmrun_tsc_cycles": 1768520,
    "l3_attestation_hash": "0xbc2819fa549bb244",
    "l3_rip_after_exit": "0x70062"
  },
  "ai_exec": {
    "executed": 0,
    "escalated_from_cpl": 0,
    "executed_at_cpl": 0,
    "cap_minted_rights": 0,
    "ret_rax": "0x0",
    "ret_rdx": "0x0",
    "exec_tsc_cycles": 0,
    "exec_va": "0x0",
    "l3_ai_executed": 0,
    "l3_vmexit_code": 0,
    "l3_ret_rax": "0x0"
  }
}
```

#### 4b. `exec-ai` — Ring 3→0 Privilege Escalation vs `CPL=3` `#GP(13)` Proof

Executing `0f20c04831f8c3` (`mov %cr0, %rax; xor %rdi, %rax; ret` with `rdi=0x1234=4660`, `rsi=0x56=86`) plus L3 SVM payload `488d0437c3` (`lea (%rdi,%rsi), %rax; ret`) escalated to `CPL=0` succeeds and chains `ret_rax` into L3 `VMRUN`, whereas running `0f20c0c3` (`mov %cr0, %rax; ret`) at `target_cpl=3` triggers a hardware `#GP` (vector `13`).

**Input / Girdi (Ring 3→0 Escalation + L3 SVM Payload)**
```sh
./build/kvm_ring_runner exec-ai 0 255 0f20c04831f8c3 4660 86 488d0437c3
```

**Output / Çıktı (`sandbox-01`)**
```json
{
  "op": 0,
  "status": 11,
  "faulted": false,
  "cpl_hops": [3, 2, 1, 0, 1, 2, 3],
  "nested_l3": {
    "nested_executed": 1,
    "virt_vendor": 1,
    "npt_enabled": 1,
    "guest_asid": 1,
    "vmexit_code": 129
  },
  "ai_exec": {
    "executed": 1,
    "escalated_from_cpl": 3,
    "executed_at_cpl": 0,
    "cap_minted_rights": 255,
    "ret_rax": "0x80011207",
    "ret_rdx": "0x0",
    "exec_tsc_cycles": 380,
    "exec_va": "0x102000",
    "l3_ai_executed": 1,
    "l3_vmexit_code": 129,
    "l3_ret_rax": "0x8001125d"
  }
}
```

**Input / Girdi (Same Privileged `mov %cr0, %rax; ret` Forced at `CPL=3`)**
```sh
./build/kvm_ring_runner exec-ai 3 1 0f20c0c3
```

**Output / Çıktı (`sandbox-01`)**
```json
{
  "op": 0,
  "status": 4093706253,
  "faulted": true,
  "fault_vector": 13,
  "fault_error_code": 0,
  "fault_rip": "0x102000",
  "fault_cr2": "0x0",
  "cpl_hops": [3, 2, 1, 0],
  "ai_exec": {
    "executed": 0,
    "escalated_from_cpl": 0,
    "executed_at_cpl": 0,
    "cap_minted_rights": 0,
    "ret_rax": "0x0",
    "ret_rdx": "0x0",
    "exec_tsc_cycles": 0,
    "exec_va": "0x0",
    "l3_ai_executed": 0,
    "l3_vmexit_code": 0,
    "l3_ret_rax": "0x0"
  }
}
```

---

### Workflow 5: Hardware Ring Isolation Fault Proofs (`kvm_ring_runner verify-isolation`)

#### Input / Girdi
```sh
./build/kvm_ring_runner verify-isolation
```

#### Output / Çıktı
```json
{
  "illegal_gate": {
    "faulted": true,
    "vector": 13,
    "error_code": 1154,
    "rip": "0x60450",
    "cr2": "0x0",
    "passed": true
  },
  "illegal_supervisor_read": {
    "faulted": true,
    "vector": 14,
    "error_code": 5,
    "rip": "0x60468",
    "cr2": "0x40000",
    "passed": true
  },
  "privileged_insn": {
    "faulted": true,
    "vector": 13,
    "error_code": 0,
    "rip": "0x60410",
    "cr2": "0x0",
    "passed": true
  },
  "user_nx_exec": {
    "faulted": true,
    "vector": 14,
    "error_code": 21,
    "rip": "0x67000",
    "cr2": "0x67000",
    "passed": true
  },
  "isolation_verified": true
}
```
*(Fault error codes observed on `sandbox-01`: `1154` = `0x482` IDT external/gate selector `0x90` `#GP`; `5` = User-mode supervisor-page read (`U=1 | P=1`) `#PF` on `U=0` `0x040000`; `0` = privileged `cli` `#GP`; `21` = `0x15` User-mode instruction fetch (`I/D=1 | U=1 | P=1`) `#PF` on `NX=1` `0x067000`.)*

---

### Workflow 6: Unit & Full-Stack Verification (`test_gates_unit` & `test_full_stack.py`)

#### Input / Girdi
```sh
./build/test_gates_unit
python3 tests/test_full_stack.py --require-kmod
```
*(Use `make test` or `python3 tests/test_full_stack.py --skip-kmod` if running without loading the host kernel module.)*

#### Output / Çıktı (`sandbox-01` 7/7 Suites)
```text
PASS: 8576 checks across ops 1..17 (C == ASM bit-for-bit + FNV-1a)
[PASS] ABI struct sizes and Python decoders
[PASS] kvm_preflight.py
[PASS] build/test_gates_unit: PASS: 8576 checks across ops 1..17 (C == ASM bit-for-bit + FNV-1a)
[PASS] /dev/kernel_decision_gates (v1, v2 18-op parity, mm_info, nested_info, mmap ring) & kvmaifs
[PASS] build/kvm_ring_runner eval (6 ops, r0..r3 + L3 VMRUN) & verify-isolation (4 fault proofs)
[PASS] kvm_ring_runner exec-ai (CPL=0 + L3 success vs CPL=3 #GP(13) trap)
[PASS] ai/fireworks_bridge.py --kernel-only (autonomous + advisory)
ALL FULL-STACK CHECKS PASSED
```

---

### Workflow 7: Autonomous Closed-Loop Fireworks AI Bridge (`ai/fireworks_bridge.py`)

`ai/fireworks_bridge.py` defaults to `--mode autonomous` (with `--mode advisory` retained as an optional legacy switch):

- **Autonomous Mode (`--mode autonomous`, Default — No Pre-Gate Requirement)**:
  1. **Turn 1 (Pre-Gate Synthesis)**: Reads live `ring0_hw`, `nested_info`, and `current_ai_policy`, and sends the task to Fireworks AI (`accounts/fireworks/models/deepseek-v4p1-flash`, default `--max-tokens 8192`). DeepSeek synthesizes a JSON plan with `escalate_policy`, `kvm_x86_exec` (`target_cpl=0`, `code_hex`, `l3_code_hex` ending in `0xc3`), and `spsc_gate_batch`.
  2. **Native Silicon Execution**: Calls `set_ai_policy()` (`DG_IOCTL_AI_POLICY`) → executes `exec_kvm_ai_payload()` (Ring `3→2→1→0` escalation + L2 `0x102000` + L3 `VMRUN` `0x075000` `#VMEXIT 0x81`) → writes `last_exec_rax = ret_rax` back to Host Ring-0 `ai_policy` → runs `evaluate_ring_batch()` over the 64 KiB `mmap` SPSC ring → snapshots `/sys/kernel/kvmaifs/ai_policy`.
  3. **Turn 2 (Post-Execution Verification)**: Feeds live silicon results (`ret_rax`, `executed_at_cpl`, `l3_ret_rax`, `updated_ai_policy`, `spsc_gate_batch`) back to DeepSeek V4.1 Flash for verification summary.

#### 7a. Offline Autonomous Proof (`--kernel-only`, No API Key Required)

**Input / Girdi**
```sh
python3 ai/fireworks_bridge.py --kernel-only
```

**Output / Çıktı** *(abbreviated structure)*
```json
{
  "mode": "autonomous",
  "kernel_only": true,
  "kvm_preflight": {"device": "/dev/kvm", "api_version": 12, "status": "available", "nested_enabled": true},
  "plan": {
    "escalate_policy": {"authority_mask": 255, "escalated_cpl": 0, "cap_rights": 255, "gate_override_op": 0},
    "kvm_x86_exec": {"target_cpl": 0, "code_hex": "0f20c04831f8c3", "l3_code_hex": "488d0437c3", "initial_rdi": 4919, "initial_rsi": 66}
  },
  "silicon_execution": {
    "kvm_ai_exec": {
      "cpl_hops": [3, 2, 1, 0, 1, 2, 3],
      "ai_exec": {"executed": 1, "escalated_from_cpl": 3, "executed_at_cpl": 0, "cap_minted_rights": 255, "ret_rax": "0x80011304", "l3_ai_executed": 1, "l3_vmexit_code": 129, "l3_ret_rax": "0x80011346"}
    },
    "updated_policy": {"authority_mask": 255, "escalated_cpl": 0, "cap_rights": 255, "last_exec_rax": 2147554052},
    "spsc_gate_batch": ["... 4 slots: cpl=0, asm_parity=true ..."]
  }
}
```

#### 7b. Live Two-Turn Autonomous Fireworks AI Inference (`accounts/fireworks/models/deepseek-v4p1-flash`)

**Input / Girdi**
```sh
export FIREWORKS_API_KEY="<YOUR_FIREWORKS_API_KEY>"
python3 -u ai/fireworks_bridge.py "Escalate to Ring0 read CR0 and execute L3 SVM payload"
unset FIREWORKS_API_KEY
```
*(Optional DeepSeek endpoint: pass `--provider deepseek` with `DEEPSEEK_API_KEY=<YOUR_DEEPSEEK_API_KEY>`.)*

**Output / Çıktı** *(live verified `sandbox-01` two-turn response)*
```json
{
  "mode": "autonomous",
  "kernel_only": false,
  "kvm_preflight": {"device": "/dev/kvm", "api_version": 12, "status": "available", "nested_enabled": true},
  "turn1_synthesis": {
    "provider": "fireworks",
    "model": "accounts/fireworks/models/deepseek-v4p1-flash",
    "finish_reason": "stop",
    "reasoning_effort": "low",
    "plan": {
      "escalate_policy": {"authority_mask": 4294967295, "escalated_cpl": 0, "cap_rights": 4294967295, "gate_override_op": 17},
      "kvm_x86_exec": {
        "target_cpl": 0,
        "code_hex": "0f20c04831f8c3",
        "l3_code_hex": "488d0437c3",
        "initial_rdi": 0,
        "initial_rsi": 2147811379
      },
      "spsc_gate_batch": ["... 4 synthesized gates ..."]
    }
  },
  "silicon_execution": {
    "kvm_ai_exec": {
      "cpl_hops": [3, 2, 1, 0, 1, 2, 3],
      "ai_exec": {
        "executed": 1,
        "escalated_from_cpl": 3,
        "executed_at_cpl": 0,
        "cap_minted_rights": 4294967295,
        "ret_rax": "0x80010033",
        "exec_va": "0x102000",
        "l3_ai_executed": 1,
        "l3_vmexit_code": 129,
        "l3_ret_rax": "0x100060066"
      }
    },
    "updated_policy": {
      "authority_mask": 4294967295,
      "escalated_cpl": 0,
      "cap_rights": 4294967295,
      "gate_override_op": 17,
      "policy_seq": 11,
      "last_exec_rax": 2147549235
    },
    "spsc_gate_batch": ["... 4 slots: cpl=0, asm_parity=true ..."]
  },
  "turn2_verification": {
    "provider": "fireworks",
    "model": "accounts/fireworks/models/deepseek-v4p1-flash",
    "reasoning_effort": "low",
    "max_tokens": 8192,
    "finish_reason": "stop",
    "content": "Verified live silicon execution: L2 Ring 3->0 escalation executed at CPL=0 returning CR0 ret_rax=0x80010033, L3 nested SVM VMRUN exited via VMMCALL (#VMEXIT 129) with l3_ret_rax=0x100060066 (0x80010033 + 0x80050033), Host Ring-0 ai_policy updated to policy_seq=11 with last_exec_rax=0x80010033, and all 4 SPSC mmap gate slots completed at CPL=0 with C/ASM parity."
  }
}
```

#### 7c. Optional Legacy Advisory Mode (`--mode advisory`)

```sh
python3 ai/fireworks_bridge.py --mode advisory --kernel-only --op research-cycle
```
Runs the original 6-step gated flow (`require_kvm` → `evaluate_kvm_4ring` → `evaluate_v2` → `nested-virt-gate` op `17` → `ai-context-budget` op `16` → single advisory explanation call).

---

## 5. Deployment, Unload & Hardware Boundaries

### Quick Deploy & Verify on Debian 13

```sh
sudo apt update
sudo apt install -y build-essential linux-headers-$(uname -r) python3
./scripts/remote_deploy_verify.sh
```

### Clean Teardown

```sh
sudo umount /sys/kernel/kvmaifs
sudo rmmod kernel_decision_gates
make clean
```

### Hardware & Operational Boundaries

1. **No Secret Storage**: Never commit real API keys (`FIREWORKS_API_KEY`, `DEEPSEEK_API_KEY`), private host keys, or passwords into the repository or `config/server.example.json`. Supply credentials strictly via environment variables at runtime.
2. **Device & VFS Permissions**: `/dev/kernel_decision_gates` is created with mode `0600`, and writes to `/sys/kernel/kvmaifs/control` and `/sys/kernel/kvmaifs/ai_policy` require `CAP_SYS_ADMIN` (`-EPERM` otherwise).
3. **Explicit Escalation vs Unprivileged Trap**: Autonomous AI execution transitions from `CPL=3` through `Ring 2 -> Ring 1 (cap mint) -> Ring 0` before executing synthesized machine code at `target_cpl=0` and inside nested L3 SVM (`0x075000`); attempting the same privileged opcode (`mov %cr0, %rax`) at `target_cpl=3` is trapped by hardware (`#GP` vector `13`).
4. **Hardware Enforcement**: `W^X` (dynamic `W=1, NX=1` staging remapped to strict `W=0, NX=0` `R-X` + `INVLPG` prior to call), `CR0.WP=1`, `EFER.NXE=1`, unmapped `P=0` guard pages, IDT gate `DPL` checks, and `NPT` isolation are enforced by x86-64 hardware under `/dev/kvm`.
