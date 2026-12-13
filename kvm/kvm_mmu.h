/* SPDX-License-Identifier: GPL-2.0 */
#ifndef KVM_MMU_H
#define KVM_MMU_H

#include <stddef.h>
#include <stdint.h>

#define KVM_PAGE_SIZE      0x1000UL
#define KVM_PTE_PRESENT    (1ULL << 0)
#define KVM_PTE_WRITABLE   (1ULL << 1)
#define KVM_PTE_USER       (1ULL << 2)
#define KVM_PTE_ACCESSED   (1ULL << 5)
#define KVM_PTE_DIRTY      (1ULL << 6)
#define KVM_PTE_NX         (1ULL << 63)

struct __attribute__((packed)) kvm_tss64 {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist[7];
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
};

int kvm_mmu_init_tables(uint8_t *guest_mem, size_t mem_size);
uint64_t kvm_mmu_get_pte(const uint8_t *guest_mem, uint64_t gpa);
uint64_t kvm_mmu_get_npt_pte(const uint8_t *guest_mem, uint64_t gpa);

#endif /* KVM_MMU_H */
