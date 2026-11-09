// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2024 Loongson Technology Corporation Limited
 */

#include <linux/pageattr.h>
#include <linux/pgtable.h>
#include <asm/set_memory.h>
#include <asm/tlbflush.h>

void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	unsigned long val = pte_val(ptep_get(leaf->kpte));
	enum pgtable_level level = leaf->level;

	if (level != PGTABLE_LEVEL_PTE) {
		val &= ~_PAGE_HUGE;
		if (val & _PAGE_HGLOBAL)
			val |= _PAGE_GLOBAL;
		val &= ~_PAGE_HGLOBAL;
	}
	leaf->pfn = (val & _PFN_MASK) >> PFN_PTE_SHIFT;
	leaf->prot = __pgprot(val & ~_PFN_MASK);
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	enum pgtable_level level = leaf->level;
	unsigned long val = pgprot_val(prot);
	unsigned long pfn = leaf->pfn;
	pte_t *kpte = leaf->kpte;

	if (level != PGTABLE_LEVEL_PTE) {
		if (val & _PAGE_GLOBAL)
			val |= _PAGE_HGLOBAL;
		val |= _PAGE_HUGE;
	}
	set_pte(kpte, pfn_pte(pfn, __pgprot(val)));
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

int arch_set_memory_masks(struct cpa_data *cpa, unsigned int ops)
{
	unsigned long set = 0, clr = 0;

	if (ops & (CPA_OP_NP | CPA_OP_P | CPA_OP_PTE))
		return -EOPNOTSUPP;

	if (cpa->addr < vm_map_base)
		return 0;

	if (ops & CPA_OP_RO)
		clr |= _PAGE_WRITE | _PAGE_DIRTY;
	if (ops & CPA_OP_RW)
		set |= _PAGE_WRITE | _PAGE_DIRTY;
	if (ops & CPA_OP_X)
		clr |= _PAGE_NO_EXEC;
	if (ops & CPA_OP_NX)
		set |= _PAGE_NO_EXEC;

	cpa->mask_set = __pgprot(set);
	cpa->mask_clr = __pgprot(clr);

	return 0;
}
