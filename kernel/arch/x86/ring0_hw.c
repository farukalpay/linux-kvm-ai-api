// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/percpu.h>
#include <linux/cpumask.h>
#include <linux/smp.h>
#include <linux/preempt.h>
#include <linux/irqflags.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/page-flags.h>
#include <linux/pgtable.h>
#include <linux/seq_file.h>
#include <linux/string.h>

#ifdef CONFIG_X86
#include <asm/processor.h>
#include <asm/processor-flags.h>
#include <asm/special_insns.h>
#include <asm/msr.h>
#include <asm/msr-index.h>
#include <asm/desc.h>
#include <asm/tsc.h>
#include <asm/page.h>
#endif

#include "uapi/gate_uapi.h"
#include "ring0_hw.h"
#include "../../mm/gate_mm.h"

DEFINE_PER_CPU(u64, kvmai_percpu_evals);

void kvmai_percpu_eval_inc(void)
{
	this_cpu_inc(kvmai_percpu_evals);
}

void kvmai_percpu_eval_add(u64 delta)
{
	if (delta)
		this_cpu_add(kvmai_percpu_evals, delta);
}

void kvmai_percpu_eval_reset(void)
{
	int cpu;

	for_each_possible_cpu(cpu)
		per_cpu(kvmai_percpu_evals, cpu) = 0;
}

void kvmai_query_ring0_hw(struct kvmai_session *s, struct dg_ring0_hw_info *hw)
{
	struct dg_shm_ring *ring;
	int cpu;

	memset(hw, 0, sizeof(*hw));
	cpu = get_cpu();

	hw->abi = DG_ABI_VERSION_V2;
	hw->cpu_id = (u32)cpu;
	hw->cpl = kvmai_current_cpl();
	hw->irqs_enabled = !irqs_disabled();

#ifdef CONFIG_X86
	{
		struct desc_ptr gdtr = { 0, 0 };
		struct desc_ptr idtr = { 0, 0 };
		unsigned short tr = 0;
		u64 val = 0;

		hw->cr0 = (u64)read_cr0();
		hw->cr4 = (u64)__read_cr4();

		if (rdmsrl_safe(MSR_EFER, &val) == 0)
			hw->efer = val;
		val = 0;
		if (rdmsrl_safe(MSR_IA32_CR_PAT, &val) == 0)
			hw->pat_msr = val;

		native_store_gdt(&gdtr);
		store_idt(&idtr);
		store_tr(tr);

		hw->gdtr_limit = gdtr.size;
		hw->idtr_limit = idtr.size;
		hw->tr_selector = tr;

#ifdef CONFIG_X86_TSC
		hw->tsc_khz_est = (u64)tsc_khz;
#endif
		hw->shm_pte_flags = (u64)pgprot_val(PAGE_KERNEL);
	}
#endif

	ring = kvmai_session_ring(s);
	if (ring && virt_addr_valid(ring)) {
		unsigned long pfn_base = page_to_pfn(virt_to_page(ring));
		unsigned int npages = DG_SHM_BYTES >> PAGE_SHIFT;
		unsigned int verified = 0;
		unsigned int i;

		hw->shm_pfn_base = (u64)pfn_base;
		for (i = 0; i < npages; ++i) {
			if (pfn_valid(pfn_base + i)) {
				struct page *pg = pfn_to_page(pfn_base + i);

				if (!PageReserved(pg) && page_count(pg) > 0)
					verified++;
			}
		}
		hw->shm_pages_verified = verified;
	}

	hw->percpu_evals = (u64)this_cpu_read(kvmai_percpu_evals);
	put_cpu();
}

static void kvmai_seq_cr0_flags(struct seq_file *m, u64 cr0)
{
#ifdef CONFIG_X86
	seq_printf(m, "cr0: 0x%016llx [%s%s%s%s%s%s%s]\n", cr0,
		   (cr0 & X86_CR0_PE) ? "PE " : "",
		   (cr0 & X86_CR0_MP) ? "MP " : "",
		   (cr0 & X86_CR0_ET) ? "ET " : "",
		   (cr0 & X86_CR0_NE) ? "NE " : "",
		   (cr0 & X86_CR0_WP) ? "WP " : "",
		   (cr0 & X86_CR0_AM) ? "AM " : "",
		   (cr0 & X86_CR0_PG) ? "PG" : "");
#else
	seq_printf(m, "cr0: 0x%016llx\n", cr0);
#endif
}

static void kvmai_seq_cr4_flags(struct seq_file *m, u64 cr4)
{
#ifdef CONFIG_X86
	seq_printf(m, "cr4: 0x%016llx [%s%s%s%s%s%s%s]\n", cr4,
		   (cr4 & X86_CR4_PAE)      ? "PAE " : "",
		   (cr4 & X86_CR4_PGE)      ? "PGE " : "",
		   (cr4 & X86_CR4_UMIP)     ? "UMIP " : "",
		   (cr4 & X86_CR4_FSGSBASE) ? "FSGSBASE " : "",
		   (cr4 & X86_CR4_OSXSAVE)  ? "OSXSAVE " : "",
		   (cr4 & X86_CR4_SMEP)     ? "SMEP " : "",
		   (cr4 & X86_CR4_SMAP)     ? "SMAP" : "");
#else
	seq_printf(m, "cr4: 0x%016llx\n", cr4);
#endif
}

static void kvmai_seq_efer_flags(struct seq_file *m, u64 efer)
{
#ifdef CONFIG_X86
	seq_printf(m, "efer: 0x%016llx [%s%s%s%s%s]\n", efer,
		   (efer & EFER_SCE)  ? "SCE " : "",
		   (efer & EFER_LME)  ? "LME " : "",
		   (efer & EFER_LMA)  ? "LMA " : "",
		   (efer & EFER_NX)   ? "NXE " : "",
		   (efer & EFER_SVME) ? "SVME" : "");
#else
	seq_printf(m, "efer: 0x%016llx\n", efer);
#endif
}

void kvmai_format_ring0_hw(struct seq_file *m)
{
	struct dg_ring0_hw_info hw;
	int cpu;

	kvmai_query_ring0_hw(NULL, &hw);
	seq_printf(m, "abi: %u\n", hw.abi);
	seq_printf(m, "cpu_id: %u\n", hw.cpu_id);
	seq_printf(m, "cpl: %u\n", hw.cpl);
	seq_printf(m, "tr_selector: 0x%04x\n", hw.tr_selector);
	seq_printf(m, "gdtr_limit: 0x%04x\n", hw.gdtr_limit);
	seq_printf(m, "idtr_limit: 0x%04x\n", hw.idtr_limit);
	kvmai_seq_cr0_flags(m, hw.cr0);
	kvmai_seq_cr4_flags(m, hw.cr4);
	kvmai_seq_efer_flags(m, hw.efer);
	seq_printf(m, "pat_msr: 0x%016llx\n", hw.pat_msr);
	seq_printf(m, "shm_pte_flags: 0x%016llx\n", hw.shm_pte_flags);
	seq_printf(m, "irqs_enabled: %u\n", hw.irqs_enabled);
	seq_printf(m, "tsc_khz_est: %llu\n", hw.tsc_khz_est);
	seq_printf(m, "current_cpu_evals: %llu\n", hw.percpu_evals);
	for_each_online_cpu(cpu) {
		seq_printf(m, "percpu_evals_cpu%d: %llu\n",
			   cpu, (u64)per_cpu(kvmai_percpu_evals, cpu));
	}
}
