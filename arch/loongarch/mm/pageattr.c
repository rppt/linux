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

static int __set_memory(unsigned long addr, int numpages, pgprot_t set_mask, pgprot_t clear_mask)
{
	struct cpa_data cpa = {
		.addr = addr,
		.numpages = numpages,
		.mask_set = set_mask,
		.mask_clr = clear_mask,
	};

	return change_page_attr(&cpa);
}
int set_memory_x(unsigned long addr, int numpages)
{
	if (addr < vm_map_base)
		return 0;

	return __set_memory(addr, numpages, __pgprot(0), __pgprot(_PAGE_NO_EXEC));
}

int set_memory_nx(unsigned long addr, int numpages)
{
	if (addr < vm_map_base)
		return 0;

	return __set_memory(addr, numpages, __pgprot(_PAGE_NO_EXEC), __pgprot(0));
}

int set_memory_ro(unsigned long addr, int numpages)
{
	if (addr < vm_map_base)
		return 0;

	return __set_memory(addr, numpages, __pgprot(0), __pgprot(_PAGE_WRITE | _PAGE_DIRTY));
}

int set_memory_rw(unsigned long addr, int numpages)
{
	if (addr < vm_map_base)
		return 0;

	return __set_memory(addr, numpages, __pgprot(_PAGE_WRITE | _PAGE_DIRTY), __pgprot(0));
}
