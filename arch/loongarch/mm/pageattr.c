// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2024 Loongson Technology Corporation Limited
 */

#include <linux/memblock.h>
#include <linux/pageattr.h>
#include <linux/pgtable.h>
#include <asm/set_memory.h>
#include <asm/tlbflush.h>

static const struct cpa_arch_info cpa_info = {
	.ops = {
		[CPA_OP_RO]	= {
			.mask_clr = __pgprot(_PAGE_WRITE | _PAGE_DIRTY) },
		[CPA_OP_RW]	= {
			.mask_set = __pgprot(_PAGE_WRITE | _PAGE_DIRTY) },
		[CPA_OP_X]	= { .mask_clr = __pgprot(_PAGE_NO_EXEC) },
		[CPA_OP_NX]	= { .mask_set = __pgprot(_PAGE_NO_EXEC) },
		[CPA_OP_ROX]	= {
			.mask_clr = __pgprot(_PAGE_WRITE | _PAGE_DIRTY |
					     _PAGE_NO_EXEC) },
		[CPA_OP_INVALID] = {
			.mask_clr = __pgprot(_PAGE_PRESENT | _PAGE_VALID) },
		[CPA_OP_DEFAULT] = { .mask_set = PAGE_KERNEL },
	},
};

const struct cpa_arch_info * __init arch_cpa_setup(void)
{
	return &cpa_info;
}

/* The direct mapping windows below vm_map_base have no page tables */
int arch_cpa_check_range(struct cpa_data *cpa)
{
	if (cpa->addr < vm_map_base)
		return 1;

	return 0;
}

/* Large leaves have the layout of PMD leaves */
void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	unsigned long val;

	if (leaf->level == PGTABLE_LEVEL_PTE)
		val = pte_val(ptep_get((pte_t *)leaf->kpte));
	else
		val = pmd_val(pmdp_get((pmd_t *)leaf->kpte));

	leaf->pfn = (val & _PFN_MASK) >> PFN_PTE_SHIFT;
	leaf->prot = __pgprot(val & ~_PFN_MASK);
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	unsigned long val = (leaf->pfn << PFN_PTE_SHIFT) | pgprot_val(prot);

	if (leaf->level == PGTABLE_LEVEL_PTE)
		set_pte(leaf->kpte, __pte(val));
	else
		set_pmd(leaf->kpte, __pmd(val));
}

void arch_cpa_flush(struct cpa_data *cpa, const struct cpa_flush_info *flush)
{
	flush_tlb_kernel_range(flush->range.start, flush->range.end);
}

bool kernel_page_present(struct page *page)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *pte;
	unsigned long addr = (unsigned long)page_address(page);

	if (addr < vm_map_base)
		return memblock_is_memory(__pa(addr));

	pgd = pgd_offset_k(addr);
	if (pgd_none(pgdp_get(pgd)))
		return false;
	if (pgd_leaf(pgdp_get(pgd)))
		return true;

	p4d = p4d_offset(pgd, addr);
	if (p4d_none(p4dp_get(p4d)))
		return false;
	if (p4d_leaf(p4dp_get(p4d)))
		return true;

	pud = pud_offset(p4d, addr);
	if (pud_none(pudp_get(pud)))
		return false;
	if (pud_leaf(pudp_get(pud)))
		return true;

	pmd = pmd_offset(pud, addr);
	if (pmd_none(pmdp_get(pmd)))
		return false;
	if (pmd_leaf(pmdp_get(pmd)))
		return true;

	pte = pte_offset_kernel(pmd, addr);
	return pte_present(ptep_get(pte));
}
