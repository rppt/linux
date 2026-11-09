// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2014, The Linux Foundation. All rights reserved.
 */
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pageattr.h>

#include <asm/tlbflush.h>
#include <asm/set_memory.h>

/*
 * Only page mappings are changed: a section has a different format and is
 * smaller than the level it is found at.
 */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	pte_t pte = ptep_get(leaf->kpte);

	if (WARN_ON_ONCE(leaf->level != PGTABLE_LEVEL_PTE)) {
		leaf->pfn = 0;
		leaf->prot = __pgprot(0);
		return;
	}

	leaf->pfn = pte_pfn(pte);
	leaf->prot = __pgprot(pte_val(pte) & ~(PHYS_MASK & (s32)PAGE_MASK));
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	if (leaf->level == PGTABLE_LEVEL_PTE)
		set_pte_ext(leaf->kpte, pfn_pte(leaf->pfn, prot), 0);
}

void arch_cpa_flush(struct cpa_data *cpa)
{
	unsigned long addr, i;

	if (!(cpa->flags & CPA_REQ_PAGES_ARRAY)) {
		flush_tlb_kernel_range(cpa->addr,
				       cpa->addr + cpa->numpages * PAGE_SIZE);
		return;
	}

	for (i = 0; i < cpa->numpages; i++) {
		addr = cpa_addr(cpa, i);
		flush_tlb_kernel_range(addr, addr + PAGE_SIZE);
	}
}

static bool range_in_range(unsigned long start, unsigned long size,
	unsigned long range_start, unsigned long range_end)
{
	return start >= range_start && start < range_end &&
		size <= range_end - start;
}

int arch_set_memory_masks(struct cpa_data *cpa, unsigned int ops)
{
	unsigned long end = PAGE_ALIGN(cpa->addr) + cpa->numpages * PAGE_SIZE;
	unsigned long start = cpa->addr & PAGE_MASK;
	unsigned long size = end - start;
	pteval_t set = 0, clr = 0;

	if (ops & CPA_OP_PTE)
		return -EOPNOTSUPP;

	if (!size)
		return 0;

	if ((ops & (CPA_OP_RO | CPA_OP_RW | CPA_OP_X | CPA_OP_NX)) &&
	    !range_in_range(start, size, MODULES_VADDR, MODULES_END) &&
	    !range_in_range(start, size, VMALLOC_START, VMALLOC_END))
		return -EINVAL;

	if (ops & CPA_OP_RO)
		set |= L_PTE_RDONLY;
	if (ops & CPA_OP_RW)
		clr |= L_PTE_RDONLY;
	if (ops & CPA_OP_NX)
		set |= L_PTE_XN;
	if (ops & CPA_OP_X)
		clr |= L_PTE_XN;
	if (ops & CPA_OP_NP)
		clr |= L_PTE_VALID;
	if (ops & CPA_OP_P)
		set |= L_PTE_VALID;

	cpa->mask_set = __pgprot(set);
	cpa->mask_clr = __pgprot(clr);

	return 0;
}

int set_memory_valid(unsigned long addr, int numpages, int enable)
{
	struct cpa_data cpa = {
		.addr = addr,
		.numpages = numpages,
		.flags = CPA_REQ_ATOMIC,
	};
	int ret;

	if (enable)
		cpa.mask_set = __pgprot(L_PTE_VALID);
	else
		cpa.mask_clr = __pgprot(L_PTE_VALID);

	ret = change_page_attr_noflush(&cpa);
	arch_cpa_flush(&cpa);

	return ret;
}
