// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2014, The Linux Foundation. All rights reserved.
 */
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pageattr.h>

#include <asm/tlbflush.h>
#include <asm/set_memory.h>

struct page_change_data {
	pgprot_t set_mask;
	pgprot_t clear_mask;
};

static int change_page_range(pte_t *ptep, unsigned long addr, void *data)
{
	struct page_change_data *cdata = data;
	pte_t pte = *ptep;

	pte = clear_pte_bit(pte, cdata->clear_mask);
	pte = set_pte_bit(pte, cdata->set_mask);

	set_pte_ext(ptep, pte, 0);
	return 0;
}

static bool range_in_range(unsigned long start, unsigned long size,
	unsigned long range_start, unsigned long range_end)
{
	return start >= range_start && start < range_end &&
		size <= range_end - start;
}

/*
 * This function assumes that the range is mapped with PAGE_SIZE pages.
 */
static int __change_memory_common(unsigned long start, unsigned long size,
				pgprot_t set_mask, pgprot_t clear_mask)
{
	struct page_change_data data;
	int ret;

	data.set_mask = set_mask;
	data.clear_mask = clear_mask;

	ret = apply_to_page_range(&init_mm, start, size, change_page_range,
				  &data);

	flush_tlb_kernel_range(start, start + size);
	return ret;
}

static const struct cpa_arch_info cpa_info = {
	.ops = {
		[CPA_OP_RO]	= { .mask_set = __pgprot(L_PTE_RDONLY) },
		[CPA_OP_RW]	= { .mask_clr = __pgprot(L_PTE_RDONLY) },
		[CPA_OP_X]	= { .mask_clr = __pgprot(L_PTE_XN) },
		[CPA_OP_NX]	= { .mask_set = __pgprot(L_PTE_XN) },
		[CPA_OP_ROX]	= { .mask_set = __pgprot(L_PTE_RDONLY),
				    .mask_clr = __pgprot(L_PTE_XN) },
	},
};

const struct cpa_arch_info * __init arch_cpa_setup(void)
{
	return &cpa_info;
}

int arch_cpa_check_range(struct cpa_data *cpa)
{
	unsigned long size = cpa->numpages * PAGE_SIZE;

	if (range_in_range(cpa->addr, size, MODULES_VADDR, MODULES_END))
		return 0;
	if (range_in_range(cpa->addr, size, VMALLOC_START, VMALLOC_END))
		return 0;

	return -EINVAL;
}

void arch_cpa_decode_leaf(struct cpa_leaf *leaf)
{
	pte_t pte;

	/* Only pages change, see arch_cpa_adjust_prot() */
	if (leaf->level != PGTABLE_LEVEL_PTE) {
		leaf->pfn = 0;
		leaf->prot = __pgprot(0);
		return;
	}

	pte = ptep_get(leaf->kpte);
	leaf->pfn = pte_pfn(pte);
	leaf->prot = __pgprot(pte_val(pte) & ~(PHYS_MASK & PAGE_MASK));
}

/* A section can be neither split nor changed */
pgprot_t arch_cpa_adjust_prot(const struct cpa_leaf *leaf, pgprot_t prot)
{
	if (leaf->level != PGTABLE_LEVEL_PTE)
		return leaf->prot;

	return prot;
}

void arch_cpa_modify_leaf(struct cpa_leaf *leaf, pgprot_t prot)
{
	set_pte_ext(leaf->kpte, pfn_pte(leaf->pfn, prot), 0);
}

void arch_cpa_flush(struct cpa_data *cpa, const struct cpa_flush_info *flush)
{
	flush_tlb_kernel_range(flush->range.start, flush->range.end);
}

/* KFENCE runs in any context, so it can't take the core's lock */
int set_memory_valid(unsigned long addr, int numpages, int enable)
{
	if (enable)
		return __change_memory_common(addr, PAGE_SIZE * numpages,
					      __pgprot(L_PTE_VALID),
					      __pgprot(0));
	else
		return __change_memory_common(addr, PAGE_SIZE * numpages,
					      __pgprot(0),
					      __pgprot(L_PTE_VALID));
}
